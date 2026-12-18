from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from typing import Dict, List

from sqlalchemy import Date, cast, delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.anomaly.db_models import FlowDailyStat as F
from app.anomaly.errors import AnomalyError
from app.anomaly.ip_scope import classify_scope, is_trackable
from app.monitoring.db_models import CapturedPacket as P

ALLOWED_DAYS = (7, 14, 30)
KEEP_DAYS = 30
CHUNK = 1000

# A flow or IP is "recurring" when seen on at least 2 days OR in at least 2 sessions.
MIN_DAYS = 2
MIN_SESSIONS = 2


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def check_days(days: int) -> int:
    if days not in ALLOWED_DAYS:
        raise AnomalyError("invalid_lookback", f"Lookback must be one of {list(ALLOWED_DAYS)} days.")
    return days


def _is_recurring(active_days: int, sessions: int) -> bool:
    return active_days >= MIN_DAYS or sessions >= MIN_SESSIONS


# ---------------------------------------------------------------- harvesting

def harvest_daily_stats(db: Session) -> int:
    """
    Copy the counts of the last 24 hours of packets into flow_daily_stats.
    Safe to run any number of times: the upsert keeps the larger value (GREATEST).
    Returns how many summary rows were written or refreshed.
    """
    since = _now() - timedelta(hours=24)

    day_key = cast(func.timezone("UTC", P.captured_at), Date).label("day_key")
    port_key = func.coalesce(P.dst_port, 0).label("port_key")

    rows = db.execute(
        select(
            day_key, P.session_id, P.src_ip, P.dst_ip, P.transport, P.protocol, port_key,
            func.count().label("packets"),
            func.coalesce(func.sum(P.length), 0).label("bytes"),
            func.max(P.captured_at).label("last_seen"),
        )
        .where(P.captured_at >= since, P.src_ip.isnot(None), P.dst_ip.isnot(None))
        .group_by(day_key, P.session_id, P.src_ip, P.dst_ip, P.transport, P.protocol, port_key)
    ).all()

    # Merge in Python so one INSERT never contains the same key twice.
    merged: Dict[tuple, dict] = {}
    for r in rows:
        if not (is_trackable(r.src_ip) and is_trackable(r.dst_ip)):
            continue  # multicast / broadcast noise is not a "regular host"
        key = (r.day_key, r.session_id, r.src_ip, r.dst_ip, r.transport, r.protocol, r.port_key)
        item = merged.setdefault(key, {"packets": 0, "bytes": 0, "last_seen": r.last_seen})
        item["packets"] += int(r.packets)
        item["bytes"] += int(r.bytes)
        if _aware(r.last_seen) > _aware(item["last_seen"]):
            item["last_seen"] = r.last_seen

    values = [
        {
            "day": k[0], "session_id": k[1], "src_ip": k[2], "dst_ip": k[3],
            "transport": k[4], "protocol": k[5], "dst_port": k[6],
            "packets": v["packets"], "bytes": v["bytes"], "last_seen_at": v["last_seen"],
        }
        for k, v in merged.items()
    ]

    written = 0
    for i in range(0, len(values), CHUNK):
        stmt = pg_insert(F).values(values[i : i + CHUNK])
        stmt = stmt.on_conflict_do_update(
            constraint="uq_flow_daily",
            set_={
                "packets": func.greatest(F.__table__.c.packets, stmt.excluded.packets),
                "bytes": func.greatest(F.__table__.c.bytes, stmt.excluded.bytes),
                "last_seen_at": func.greatest(F.__table__.c.last_seen_at, stmt.excluded.last_seen_at),
            },
        )
        db.execute(stmt)
        written += len(values[i : i + CHUNK])

    # Keep only KEEP_DAYS of history.
    cutoff = _now().date() - timedelta(days=KEEP_DAYS)
    db.execute(delete(F).where(F.day < cutoff))
    db.commit()
    return written


# ---------------------------------------------------------------- pattern queries

def _since_day(days: int) -> date:
    return _now().date() - timedelta(days=days - 1)


def _flow_rows(db: Session, days: int) -> List[dict]:
    rows = db.execute(
        select(
            F.src_ip, F.dst_ip, F.transport, F.protocol, F.dst_port,
            func.sum(F.packets), func.sum(F.bytes),
            func.count(func.distinct(F.day)),
            func.count(func.distinct(F.session_id)),
            func.max(F.last_seen_at),
        )
        .where(F.day >= _since_day(days))
        .group_by(F.src_ip, F.dst_ip, F.transport, F.protocol, F.dst_port)
    ).all()

    flows = []
    for src, dst, transport, protocol, port, packets, nbytes, active_days, sessions, last_seen in rows:
        packets, nbytes = int(packets), int(nbytes)
        flows.append(
            {
                "source_ip": src,
                "destination_ip": dst,
                "transport": transport,
                "protocol": protocol,
                "destination_port": port or None,
                "packets": packets,
                "bytes": nbytes,
                "active_days": int(active_days),
                "capture_sessions": int(sessions),
                "avg_packets_per_active_day": round(packets / max(int(active_days), 1), 1),
                "last_seen": _aware(last_seen).isoformat(),
                "recurring": _is_recurring(int(active_days), int(sessions)),
            }
        )
    return flows


def _endpoint_rows(db: Session, days: int) -> List[dict]:
    since = _since_day(days)
    info: Dict[str, dict] = defaultdict(
        lambda: {"source_packets": 0, "destination_packets": 0, "days": set(), "sessions": set(), "last": None}
    )

    for column, key in ((F.src_ip, "source_packets"), (F.dst_ip, "destination_packets")):
        rows = db.execute(
            select(column, F.day, F.session_id, func.sum(F.packets), func.max(F.last_seen_at))
            .where(F.day >= since)
            .group_by(column, F.day, F.session_id)
        ).all()
        for ip, day, session_id, packets, last_seen in rows:
            entry = info[ip]
            entry[key] += int(packets)
            entry["days"].add(day)
            entry["sessions"].add(session_id)
            if entry["last"] is None or _aware(last_seen) > _aware(entry["last"]):
                entry["last"] = last_seen

    endpoints = []
    for ip, e in info.items():
        observations = e["source_packets"] + e["destination_packets"]
        active_days, sessions = len(e["days"]), len(e["sessions"])
        endpoints.append(
            {
                "ip_address": ip,
                "scope": classify_scope(ip),
                "observations": observations,
                "source_packets": e["source_packets"],
                "destination_packets": e["destination_packets"],
                "active_days": active_days,
                "capture_sessions": sessions,
                "avg_observations_per_session": round(observations / max(sessions, 1), 1),
                "last_seen": _aware(e["last"]).isoformat(),
                "recurring": _is_recurring(active_days, sessions),
            }
        )
    return endpoints


def pattern_analysis(db: Session, days: int = 30, limit: int = 50, harvest: bool = True) -> dict:
    check_days(days)
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        raise AnomalyError("invalid_limit", "Limit must be a number.")

    if harvest:
        harvest_daily_stats(db)

    flows = _flow_rows(db, days)
    endpoints = _endpoint_rows(db, days)

    recurring_flows = sorted((f for f in flows if f["recurring"]), key=lambda f: f["packets"], reverse=True)
    recurring_ips = sorted((e for e in endpoints if e["recurring"]), key=lambda e: e["observations"], reverse=True)

    days_with_data, sessions_covered = db.execute(
        select(func.count(func.distinct(F.day)), func.count(func.distinct(F.session_id)))
        .where(F.day >= _since_day(days))
    ).one()

    return {
        "lookback_days": days,
        "summary": {
            "flows_total": len(flows),
            "recurring_flows": len(recurring_flows),
            "provisional_flows": len(flows) - len(recurring_flows),
            "regular_ips": len(recurring_ips),
            "days_with_data": int(days_with_data),
            "capture_sessions_covered": int(sessions_covered),
        },
        "top_endpoints": recurring_ips[:6],
        "regular_ips": recurring_ips[:limit],
        "regular_flows": recurring_flows[:limit],
        "rule": (
            "A flow or IP is recurring when it appears on at least two different days "
            "or in at least two separate capture sessions. Anything seen in only one "
            "session on one day is provisional."
        ),
        "note": (
            "Patterns are built from daily packet counts kept for 30 days (no payloads). "
            "With little capture history most items are provisional; the baseline "
            "becomes more reliable as more sessions are captured."
        ),
    }