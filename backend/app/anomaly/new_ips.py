from datetime import datetime, timedelta, timezone
from typing import Dict

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.anomaly.db_models import KnownEndpoint
from app.anomaly.errors import AnomalyError
from app.anomaly.ip_scope import classify_scope, is_trackable
from app.monitoring.db_models import CapturedPacket as P

ALLOWED_HOURS = (1, 6, 24)   # 24 = the packet retention limit in Module 2
CHUNK = 1000


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def check_hours(hours: int) -> int:
    if hours not in ALLOWED_HOURS:
        raise AnomalyError(
            "invalid_window", f"Window must be one of {list(ALLOWED_HOURS)} hours."
        )
    return hours


def window_ip_stats(db: Session, hours: int) -> Dict[str, dict]:
    """
    For every IP seen in the last `hours`: how many packets it sent, how many it
    received, the bytes on those packets, and its earliest/latest packet time.
    """
    since = _now() - timedelta(hours=hours)
    stats: Dict[str, dict] = {}

    for column, key in ((P.src_ip, "source_observations"), (P.dst_ip, "destination_observations")):
        rows = db.execute(
            select(
                column,
                func.count(),
                func.coalesce(func.sum(P.length), 0),
                func.min(P.captured_at),
                func.max(P.captured_at),
                func.min(P.session_id),
            )
            .where(P.captured_at >= since, column.isnot(None))
            .group_by(column)
        ).all()

        for ip, count, total_bytes, first_at, last_at, first_session in rows:
            if not is_trackable(ip):
                continue
            entry = stats.setdefault(
                ip,
                {
                    "source_observations": 0,
                    "destination_observations": 0,
                    "observed_bytes": 0,
                    "first_packet_at": first_at,
                    "last_packet_at": last_at,
                    "first_session_id": first_session,
                },
            )
            entry[key] += int(count)
            entry["observed_bytes"] += int(total_bytes)
            if _aware(first_at) < _aware(entry["first_packet_at"]):
                entry["first_packet_at"] = first_at
            if _aware(last_at) > _aware(entry["last_packet_at"]):
                entry["last_packet_at"] = last_at
            if first_session is not None and (
                entry["first_session_id"] is None or first_session < entry["first_session_id"]
            ):
                entry["first_session_id"] = first_session
    return stats


def sync_known_endpoints(db: Session, stats: Dict[str, dict]) -> int:
    """
    Remember every IP in `stats`. Unseen IPs are inserted with their first packet time.
    Already-known IPs only get their last_seen_at moved forward.
    Returns how many brand-new IPs were recorded.
    """
    ips = list(stats.keys())
    inserted = 0

    for i in range(0, len(ips), CHUNK):
        chunk = ips[i : i + CHUNK]

        # ON CONFLICT DO NOTHING: if two requests race, the unique IP column
        # protects us and the loser simply skips the row.
        values = [
            {
                "ip_address": ip,
                "scope": classify_scope(ip),
                "first_seen_at": stats[ip]["first_packet_at"],
                "last_seen_at": stats[ip]["last_packet_at"],
                "first_session_id": stats[ip]["first_session_id"],
                "total_observations": stats[ip]["source_observations"]
                + stats[ip]["destination_observations"],
            }
            for ip in chunk
        ]
        result = db.execute(
            pg_insert(KnownEndpoint)
            .values(values)
            .on_conflict_do_nothing(index_elements=["ip_address"])
        )
        inserted += result.rowcount or 0

        # Move last_seen_at forward for IPs that were already known.
        known = db.execute(
            select(KnownEndpoint).where(KnownEndpoint.ip_address.in_(chunk))
        ).scalars().all()
        for row in known:
            latest = stats[row.ip_address]["last_packet_at"]
            if _aware(latest) > _aware(row.last_seen_at):
                row.last_seen_at = latest

    db.commit()
    return inserted


def list_new_ips(db: Session, hours: int = 1) -> dict:
    """The 'Newly observed IP addresses' table."""
    check_hours(hours)
    stats = window_ip_stats(db, hours)
    sync_known_endpoints(db, stats)

    since = _now() - timedelta(hours=hours)
    rows = db.execute(
        select(KnownEndpoint)
        .where(KnownEndpoint.first_seen_at >= since)
        .order_by(KnownEndpoint.first_seen_at.desc())
    ).scalars().all()

    items = []
    for row in rows:
        s = stats.get(row.ip_address, {})
        items.append(
            {
                "ip_address": row.ip_address,
                "scope": row.scope,
                "first_seen_at": _aware(row.first_seen_at).isoformat(),
                "source_observations": s.get("source_observations", 0),
                "destination_observations": s.get("destination_observations", 0),
                "observed_bytes": s.get("observed_bytes", 0),
            }
        )

    scope_counts: Dict[str, int] = {}
    for item in items:
        scope_counts[item["scope"]] = scope_counts.get(item["scope"], 0) + 1

    return {
        "window_hours": hours,
        "count": len(items),
        "by_scope": scope_counts,
        "items": items,
        "note": (
            "A newly observed IP is a first sighting, not proof of an attack. "
            "On the first run there is no history, so every IP seen counts as new."
        ),
    }