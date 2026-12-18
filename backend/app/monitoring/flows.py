from datetime import timedelta
from typing import Optional

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.monitoring import analytics as an
from app.monitoring.db_models import CapturedPacket as P

ACTIVE_SECONDS = 30
MAX_LIMIT = 50

NOTE = (
    "Flows are estimated from captured packets: packets belong to the same flow when they share the "
    "same two addresses, ports and transport protocol. A flow is active when a packet was seen in the "
    "last 30 seconds. This is an estimate, not a confirmed TCP connection state."
)

_NAMES = ("ip_a", "port_a", "ip_b", "port_b", "transport")


def _key_expressions() -> list:
    """
    A direction-independent flow key: endpoint A is the one with the smaller IP address,
    so a packet A->B and its reply B->A produce exactly the same key.
    """
    a_first = P.src_ip <= P.dst_ip
    return [
        case((a_first, P.src_ip), else_=P.dst_ip),
        case((a_first, P.src_port), else_=P.dst_port),
        case((a_first, P.dst_ip), else_=P.src_ip),
        case((a_first, P.dst_port), else_=P.src_port),
        P.transport,
    ]


def _labeled(expressions: list) -> list:
    return [expr.label(name) for expr, name in zip(expressions, _NAMES)]


def flow_summary(db: Session, session_id: int, minutes: Optional[int] = None, limit: int = 10) -> dict:
    if not 1 <= limit <= MAX_LIMIT:
        raise an.AnalyticsError("invalid_limit", f"Top list size must be between 1 and {MAX_LIMIT}.")

    session = an.get_session(db, session_id)
    w = an.resolve_window(session, minutes)
    local = set(session.local_addresses or [])
    active_since = w.end - timedelta(seconds=ACTIVE_SECONDS)
    keys = _key_expressions()

    has_ips = [P.session_id == session.id, P.src_ip.is_not(None), P.dst_ip.is_not(None)]
    in_window = [*has_ips, P.captured_at >= w.start, P.captured_at <= w.end + an.SLACK]
    recent = [*has_ips, P.captured_at >= active_since, P.captured_at <= w.end + an.SLACK]

    # ---- how many flows are active right now, per transport ----
    recent_flows = select(*_labeled(keys)).where(*recent).group_by(*keys).subquery()
    by_transport = {
        transport: int(n)
        for transport, n in db.execute(
            select(recent_flows.c.transport, func.count()).group_by(recent_flows.c.transport)
        )
    }

    # ---- the busiest conversations in the selected window ----
    size = func.coalesce(func.sum(P.length), 0)
    bytes_in = func.coalesce(func.sum(case((P.direction == "incoming", P.length), else_=0)), 0)
    bytes_out = func.coalesce(func.sum(case((P.direction == "outgoing", P.length), else_=0)), 0)

    rows = db.execute(
        select(
            *_labeled(keys),
            func.count().label("packets"),
            size.label("bytes"),
            bytes_in.label("bytes_in"),
            bytes_out.label("bytes_out"),
            func.min(P.captured_at).label("first_seen"),
            func.max(P.captured_at).label("last_seen"),
            func.mode().within_group(P.protocol).label("protocol"),
        )
        .where(*in_window)
        .group_by(*keys)
        .order_by(size.desc(), func.count().desc())
        .limit(limit)
    ).all()

    distinct = select(*_labeled(keys)).where(*in_window).group_by(*keys).subquery()
    total_conversations = int(db.scalar(select(func.count()).select_from(distinct)) or 0)

    conversations = [
        {
            "a": {"ip": r.ip_a, "port": r.port_a, "is_local": r.ip_a in local},
            "b": {"ip": r.ip_b, "port": r.port_b, "is_local": r.ip_b in local},
            "transport": r.transport,
            "protocol": r.protocol,
            "packets": int(r.packets),
            "bytes": int(r.bytes),
            "bytes_in": int(r.bytes_in),
            "bytes_out": int(r.bytes_out),
            "first_seen": r.first_seen,
            "last_seen": r.last_seen,
            "active": an._aware(r.last_seen) >= active_since,
        }
        for r in rows
    ]

    return {
        "session": an.session_info(session),
        "window": an._window_info(w),
        "active_seconds": ACTIVE_SECONDS,
        "active": {"total": sum(by_transport.values()), "by_transport": by_transport},
        "total_conversations": total_conversations,
        "conversations": conversations,
        "note": NOTE,
    }