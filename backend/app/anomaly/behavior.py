import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from app.anomaly.errors import AnomalyError
from app.anomaly.new_ips import check_hours
from app.monitoring.db_models import CapturedPacket as P

MAX_LIMIT = 500

# Whitelist: the sort value from the URL is never put into SQL directly.
SORT_OPTIONS = ("bytes", "packets", "last_seen")


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    value = _aware(value)
    return value.isoformat() if value else None


def behavior_analysis(
    db: Session,
    hours: int = 1,
    limit: int = 100,
    sort: str = "bytes",
    ip: Optional[str] = None,
    protocol: Optional[str] = None,
) -> dict:
    check_hours(hours)

    if sort not in SORT_OPTIONS:
        raise AnomalyError("invalid_sort", f"Sort must be one of {list(SORT_OPTIONS)}.")

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise AnomalyError("invalid_limit", "Limit must be a number.")
    limit = max(1, min(limit, MAX_LIMIT))

    if ip:
        ip = ip.strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise AnomalyError("invalid_ip", "That is not a valid IP address.")
    if protocol:
        protocol = protocol.strip()
        if len(protocol) > 40:
            raise AnomalyError("invalid_protocol", "Protocol name is too long.")

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)

    conditions = [P.captured_at >= since]
    if ip:
        conditions.append(or_(P.src_ip == ip, P.dst_ip == ip))
    if protocol:
        conditions.append(P.protocol == protocol)

    # ---------- summary cards ----------
    packets, total_bytes, src_ips, dst_ips, protocols = db.execute(
        select(
            func.count(),
            func.coalesce(func.sum(P.length), 0),
            func.count(func.distinct(P.src_ip)),
            func.count(func.distinct(P.dst_ip)),
            func.count(func.distinct(P.protocol)),
        ).where(*conditions)
    ).one()

    flow_keys = (
        select(P.src_ip, P.dst_ip, P.transport, P.protocol, P.src_port, P.dst_port)
        .where(*conditions)
        .distinct()
        .subquery()
    )
    flow_count = db.execute(select(func.count()).select_from(flow_keys)).scalar_one()

    # ---------- the flow table ----------
    packet_count = func.count().label("packets")
    byte_sum = func.coalesce(func.sum(P.length), 0).label("bytes")
    first_seen = func.min(P.captured_at).label("first_seen")
    last_seen = func.max(P.captured_at).label("last_seen")
    order_column = {"bytes": byte_sum, "packets": packet_count, "last_seen": last_seen}[sort]

    rows = db.execute(
        select(
            P.src_ip, P.dst_ip, P.transport, P.protocol, P.src_port, P.dst_port,
            packet_count, byte_sum, first_seen, last_seen,
        )
        .where(*conditions)
        .group_by(P.src_ip, P.dst_ip, P.transport, P.protocol, P.src_port, P.dst_port)
        .order_by(desc(order_column))
        .limit(limit)
    ).all()

    items = []
    for r in rows:
        duration = (_aware(r.last_seen) - _aware(r.first_seen)).total_seconds()
        items.append(
            {
                "source_ip": r.src_ip,
                "destination_ip": r.dst_ip,
                "transport": r.transport,
                "protocol": r.protocol,
                "source_port": r.src_port,
                "destination_port": r.dst_port,
                "packets": int(r.packets),
                "bytes": int(r.bytes),
                "avg_packet_size": round(int(r.bytes) / int(r.packets), 1),
                "first_seen": _iso(r.first_seen),
                "last_seen": _iso(r.last_seen),
                "duration_seconds": round(duration, 1),
                "avg_packets_per_second": round(int(r.packets) / max(duration, 1.0), 2),
            }
        )

    return {
        "window_hours": hours,
        "data_source": "PostgreSQL / TShark",
        "summary": {
            "packets_analyzed": int(packets),
            "traffic_bytes": int(total_bytes),
            "unique_source_ips": int(src_ips),
            "unique_destination_ips": int(dst_ips),
            "protocols": int(protocols),
            "flows": int(flow_count),
        },
        "returned": len(items),
        "truncated": int(flow_count) > len(items),
        "sort": sort,
        "items": items,
        "note": (
            "Flows are grouped by source IP, destination IP, protocol, source port and "
            "destination port from packet metadata. Packet payloads are not stored. "
            "Average packets per second is the packet count over the flow's observed "
            "span (minimum 1 second), not a peak rate."
        ),
    }