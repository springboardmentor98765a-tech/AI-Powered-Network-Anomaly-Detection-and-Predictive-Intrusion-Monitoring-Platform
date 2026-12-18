import ipaddress
import math
import re
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional

from sqlalchemy import case, extract, func, or_, select, union
from sqlalchemy.orm import Session

from app.models import User
from app.monitoring.db_models import CapturedPacket as P
from app.monitoring.db_models import CaptureSession as S
from app.monitoring.packet_parser import flags_to_text

ALLOWED_WINDOWS = (15, 30, 60, 120)                       # minutes
ALLOWED_BUCKETS = (5, 10, 15, 20, 30, 60, 120, 300, 600, 1800, 3600)   # seconds
DEFAULT_BUCKET = {15: 10, 30: 20, 60: 60, 120: 120}       # about 60 to 90 points per chart
DIRECTIONS = ("incoming", "outgoing", "local", "broadcast_multicast", "link_layer", "unattributed")

RATE_SECONDS = 10          # span used for upload and download rates
SAVE_LAG_SECONDS = 3       # packets are saved every ~2 s, so the newest seconds are not in the database yet
SLACK = timedelta(seconds=2)
MAX_BUCKETS = 600
MAX_PAGE = 200
TOP_DEFAULT = 10

_PROTOCOL_TEXT = re.compile(r"^[A-Za-z0-9 ./+_-]{1,40}$")
_IP_PREFIX = re.compile(r"^[0-9a-fA-F:.]{1,45}$")


class AnalyticsError(Exception):
    """A problem with the request, with a short code the API can turn into a message."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class Window(NamedTuple):
    start: datetime
    end: datetime
    minutes: Optional[int]
    running: bool


def _i(value) -> int:
    """Database sums can come back as Decimal. Always give plain integers."""
    return int(value or 0)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# ---------------- sessions and windows ----------------

def get_session(db: Session, session_id: int) -> S:
    row = db.execute(
        select(S).where(S.id == session_id).execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if row is None:
        raise AnalyticsError("session_not_found", "Capture session not found.")
    return row


def resolve_window(session: S, minutes: Optional[int]) -> Window:
    """
    The time range to analyse. It ends at 'now' while the session is running and at the
    stop time once it has stopped, so an old session still shows its own last minutes.
    """
    if minutes is not None and minutes not in ALLOWED_WINDOWS:
        raise AnalyticsError(
            "invalid_window", f"Time window must be one of {', '.join(map(str, ALLOWED_WINDOWS))} minutes."
        )
    running = session.status == "running"
    end = datetime.now(timezone.utc) if running else _aware(session.stopped_at or datetime.now(timezone.utc))
    start = _aware(session.started_at)
    if minutes is not None:
        start = max(start, end - timedelta(minutes=minutes))
    return Window(start, end, minutes, running)


def _cond(session_id: int, w: Window) -> list:
    return [P.session_id == session_id, P.captured_at >= w.start, P.captured_at <= w.end + SLACK]


def _window_info(w: Window) -> dict:
    return {
        "start": w.start,
        "end": w.end,
        "minutes": w.minutes,
        "seconds": round((w.end - w.start).total_seconds(), 1),
        "running": w.running,
    }


def session_info(row: S, started_by_name: Optional[str] = None) -> dict:
    return {
        "id": row.id,
        "interface": row.interface_name,
        "interface_id": row.interface_id,
        "status": row.status,
        "started_at": row.started_at,
        "stopped_at": row.stopped_at,
        "started_by": row.started_by,
        "started_by_name": started_by_name,
        "packets_captured": row.packets_captured,
        "packets_stored": row.packets_stored,
        "bytes_total": row.bytes_total,
        "queue_dropped": row.queue_dropped,
        "db_dropped": row.db_dropped,
        "malformed": row.malformed,
        "stop_reason": row.stop_reason,
        "local_addresses": row.local_addresses or [],
    }


def _starter_name(db: Session, session: S) -> Optional[str]:
    if session.started_by is None:
        return None
    return db.scalar(select(User.name).where(User.id == session.started_by))


def list_sessions(db: Session, limit: int = 20) -> list[dict]:
    limit = max(1, min(int(limit), 100))
    rows = db.execute(
        select(S, User.name)
        .outerjoin(User, S.started_by == User.id)
        .order_by(S.started_at.desc(), S.id.desc())
        .limit(limit)
    ).all()
    return [session_info(session, name) for session, name in rows]


# ---------------- summary ----------------

def _top(db: Session, cond: list, column, peer, local: set, limit: int) -> list[dict]:
    size = func.coalesce(func.sum(P.length), 0)
    rows = db.execute(
        select(column, func.count(), size, func.count(func.distinct(peer)))
        .where(*cond, column.is_not(None))
        .group_by(column)
        .order_by(size.desc(), column)
        .limit(limit)
    ).all()
    return [
        {"ip": ip, "packets": n, "bytes": _i(total), "peers": peers, "is_local": ip in local}
        for ip, n, total, peers in rows
    ]


def _rates(db: Session, session: S, w: Window) -> Optional[dict]:
    if not w.running:
        return None
    end = w.end - timedelta(seconds=SAVE_LAG_SECONDS)
    start = end - timedelta(seconds=RATE_SECONDS)
    rows = db.execute(
        select(P.direction, func.coalesce(func.sum(P.length), 0))
        .where(P.session_id == session.id, P.captured_at > start, P.captured_at <= end)
        .group_by(P.direction)
    ).all()
    by_dir = {name: _i(total) for name, total in rows}
    down = by_dir.get("incoming", 0) * 8 / RATE_SECONDS
    up = by_dir.get("outgoing", 0) * 8 / RATE_SECONDS
    return {
        "window_seconds": RATE_SECONDS,
        "lag_seconds": SAVE_LAG_SECONDS,
        "download_bps": down,
        "upload_bps": up,
        "total_bps": down + up,
    }


def summary(db: Session, session_id: int, minutes: Optional[int] = None, top: int = TOP_DEFAULT) -> dict:
    if not 1 <= top <= 50:
        raise AnalyticsError("invalid_limit", "Top list size must be between 1 and 50.")
    session = get_session(db, session_id)
    w = resolve_window(session, minutes)
    cond = _cond(session.id, w)
    local = set(session.local_addresses or [])

    packets, nbytes = db.execute(
        select(func.count(), func.coalesce(func.sum(P.length), 0)).where(*cond)
    ).one()
    packets, nbytes = _i(packets), _i(nbytes)

    directions = {d: {"packets": 0, "bytes": 0} for d in DIRECTIONS}
    for name, n, total in db.execute(
        select(P.direction, func.count(), func.coalesce(func.sum(P.length), 0))
        .where(*cond)
        .group_by(P.direction)
    ):
        directions[name] = {"packets": n, "bytes": _i(total)}

    unique_sources = db.scalar(select(func.count(func.distinct(P.src_ip))).where(*cond, P.src_ip.is_not(None)))
    unique_destinations = db.scalar(select(func.count(func.distinct(P.dst_ip))).where(*cond, P.dst_ip.is_not(None)))
    src_q = select(P.src_ip.label("ip")).where(*cond, P.src_ip.is_not(None))
    dst_q = select(P.dst_ip.label("ip")).where(*cond, P.dst_ip.is_not(None))
    hosts = db.scalar(select(func.count()).select_from(union(src_q, dst_q).subquery()))

    return {
        "session": session_info(session, _starter_name(db, session)),
        "window": _window_info(w),
        "totals": {
            "packets": packets,
            "bytes": nbytes,
            "average_packet_bytes": round(nbytes / packets, 1) if packets else 0,
        },
        "direction": directions,
        "unique": {
            "sources": _i(unique_sources),
            "destinations": _i(unique_destinations),
            "hosts": _i(hosts),
        },
        "top_sources": _top(db, cond, P.src_ip, P.dst_ip, local, top),
        "top_destinations": _top(db, cond, P.dst_ip, P.src_ip, local, top),
        "rates": _rates(db, session, w),
    }


# ---------------- protocol statistics ----------------

def _percent(part: int, whole: int) -> float:
    return round(part * 100 / whole, 2) if whole else 0.0


def protocol_stats(db: Session, session_id: int, minutes: Optional[int] = None) -> dict:
    session = get_session(db, session_id)
    w = resolve_window(session, minutes)
    cond = _cond(session.id, w)

    rows = db.execute(
        select(
            P.protocol,
            func.count(),
            func.coalesce(func.sum(P.length), 0),
            func.coalesce(func.sum(case((P.basis == "port_guess", 1), else_=0)), 0),
            func.coalesce(func.sum(case((P.encrypted.is_(True), 1), else_=0)), 0),
        )
        .where(*cond)
        .group_by(P.protocol)
        .order_by(func.count().desc(), P.protocol)
    ).all()
    total_packets = sum(r[1] for r in rows)
    total_bytes = sum(_i(r[2]) for r in rows)

    protocols = [
        {
            "protocol": name,
            "packets": n,
            "bytes": _i(size),
            "pct_packets": _percent(n, total_packets),
            "pct_bytes": _percent(_i(size), total_bytes),
            "guessed_packets": _i(guessed),       # named from the port only
            "encrypted_packets": _i(enc),         # confirmed encrypted
        }
        for name, n, size, guessed, enc in rows
    ]

    transports = [
        {
            "transport": name,
            "packets": n,
            "bytes": _i(size),
            "pct_packets": _percent(n, total_packets),
            "pct_bytes": _percent(_i(size), total_bytes),
        }
        for name, n, size in db.execute(
            select(P.transport, func.count(), func.coalesce(func.sum(P.length), 0))
            .where(*cond)
            .group_by(P.transport)
            .order_by(func.count().desc(), P.transport)
        )
    ]

    ports: dict[int, dict] = {}
    for port, protocol, n, size in db.execute(
        select(P.dst_port, P.protocol, func.count(), func.coalesce(func.sum(P.length), 0))
        .where(*cond, P.dst_port.is_not(None))
        .group_by(P.dst_port, P.protocol)
        .order_by(func.count().desc())
        .limit(500)
    ):
        entry = ports.setdefault(port, {"port": port, "packets": 0, "bytes": 0, "names": {}})
        entry["packets"] += n
        entry["bytes"] += _i(size)
        entry["names"][protocol] = entry["names"].get(protocol, 0) + n
    top_ports = []
    for entry in sorted(ports.values(), key=lambda e: (-e["packets"], e["port"]))[:TOP_DEFAULT]:
        top_ports.append(
            {
                "port": entry["port"],
                "protocol": max(entry["names"], key=entry["names"].get),
                "packets": entry["packets"],
                "bytes": entry["bytes"],
            }
        )

    return {
        "session": session_info(session),
        "window": _window_info(w),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocols": protocols,
        "transports": transports,
        "top_ports": top_ports,
    }


# ---------------- timeline ----------------

def _default_bucket(w: Window) -> int:
    if w.minutes in DEFAULT_BUCKET:
        return DEFAULT_BUCKET[w.minutes]
    seconds = max(1.0, (w.end - w.start).total_seconds())
    for bucket in ALLOWED_BUCKETS:
        if seconds / bucket <= 90:
            return bucket
    return ALLOWED_BUCKETS[-1]


def timeline(
    db: Session, session_id: int, minutes: Optional[int] = None, bucket_seconds: Optional[int] = None
) -> dict:
    session = get_session(db, session_id)
    w = resolve_window(session, minutes)
    bucket = bucket_seconds if bucket_seconds is not None else _default_bucket(w)
    if bucket not in ALLOWED_BUCKETS:
        raise AnalyticsError(
            "invalid_bucket", f"Bucket size must be one of {', '.join(map(str, ALLOWED_BUCKETS))} seconds."
        )

    first = int(w.start.timestamp() // bucket) * bucket
    last = int(w.end.timestamp() // bucket) * bucket
    count = (last - first) // bucket + 1
    if count > MAX_BUCKETS:
        raise AnalyticsError(
            "invalid_bucket", f"That would need {count} points. Use a larger bucket (at most {MAX_BUCKETS} points)."
        )

    # Every bucket exists, even when it has no traffic, so the chart has no gaps
    points: dict[int, dict] = {}
    for i in range(count):
        epoch = first + i * bucket
        points[epoch] = {
            "epoch": epoch,
            "t": datetime.fromtimestamp(epoch, tz=timezone.utc),
            "bytes_in": 0, "bytes_out": 0, "bytes_other": 0,
            "packets_in": 0, "packets_out": 0, "packets_other": 0,
        }

    bucket_start = (func.floor(extract("epoch", P.captured_at) / bucket) * bucket).label("b")
    rows = db.execute(
        select(bucket_start, P.direction, func.count(), func.coalesce(func.sum(P.length), 0))
        .where(*_cond(session.id, w))
        .group_by(bucket_start, P.direction)
    ).all()

    for key, direction, n, size in rows:
        epoch = min(int(key), last)          # packets in the 2-second slack land in the last bucket
        point = points.get(epoch)
        if point is None:
            continue
        suffix = "in" if direction == "incoming" else "out" if direction == "outgoing" else "other"
        point[f"bytes_{suffix}"] += _i(size)
        point[f"packets_{suffix}"] += n

    result = []
    for point in points.values():
        point["bytes_total"] = point["bytes_in"] + point["bytes_out"] + point["bytes_other"]
        point["packets_total"] = point["packets_in"] + point["packets_out"] + point["packets_other"]
        result.append(point)

    return {
        "session": session_info(session),
        "window": _window_info(w),
        "bucket_seconds": bucket,
        "points": result,
    }


# ---------------- packet search ----------------

def _ip_condition(text: str):
    """A full IP address matches exactly. The start of one (for example 192.168.) matches by prefix."""
    text = text.strip()
    try:
        exact = str(ipaddress.ip_address(text))
        return or_(P.src_ip == exact, P.dst_ip == exact)
    except ValueError:
        pass
    if not _IP_PREFIX.match(text) or not ("." in text or ":" in text):
        raise AnalyticsError(
            "invalid_ip", "Enter a full IP address, or the start of one such as 192.168. or 2001:db8"
        )
    prefix = text.lower()                    # only hex digits, '.' and ':' can get here, so no wildcards
    return or_(P.src_ip.like(prefix + "%"), P.dst_ip.like(prefix + "%"))


def _exact_ip(text: str, label: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise AnalyticsError("invalid_ip", f"{label} must be a full, valid IP address.") from None


def _packet_dict(p: P) -> dict:
    return {
        "id": p.id,
        "time": p.captured_at,
        "src_ip": p.src_ip,
        "src_port": p.src_port,
        "dst_ip": p.dst_ip,
        "dst_port": p.dst_port,
        "transport": p.transport,
        "protocol": p.protocol,
        "basis": p.basis,
        "encrypted": p.encrypted,
        "length": p.length,
        "direction": p.direction,
        "tcp_flags": flags_to_text(p.tcp_flags),
        "stack": p.stack,
    }


def search_packets(
    db: Session,
    session_id: int,
    minutes: Optional[int] = None,
    ip: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    port: Optional[int] = None,
    direction: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    if not 1 <= limit <= MAX_PAGE:
        raise AnalyticsError("invalid_limit", f"Page size must be between 1 and {MAX_PAGE}.")
    if offset < 0:
        raise AnalyticsError("invalid_limit", "Offset cannot be negative.")

    session = get_session(db, session_id)
    window = None
    if minutes is not None:
        window = resolve_window(session, minutes)
        cond = _cond(session.id, window)
    else:
        cond = [P.session_id == session.id]

    if date_from is not None:
        cond.append(P.captured_at >= _aware(date_from))
    if date_to is not None:
        cond.append(P.captured_at <= _aware(date_to))
    if ip:
        cond.append(_ip_condition(ip))
    if src_ip:
        cond.append(P.src_ip == _exact_ip(src_ip, "Source IP"))
    if dst_ip:
        cond.append(P.dst_ip == _exact_ip(dst_ip, "Destination IP"))
    if protocol:
        protocol = protocol.strip()
        if not _PROTOCOL_TEXT.match(protocol):
            raise AnalyticsError("invalid_protocol", "Protocol contains characters that are not allowed.")
        name = protocol.lower()
        # Matches the protocol name (HTTPS) or the transport (TCP)
        cond.append(or_(func.lower(P.protocol) == name, func.lower(P.transport) == name))
    if port is not None:
        if not 0 <= int(port) <= 65535:
            raise AnalyticsError("invalid_port", "Port must be between 0 and 65535.")
        cond.append(or_(P.src_port == int(port), P.dst_port == int(port)))
    if direction:
        if direction not in DIRECTIONS:
            raise AnalyticsError("invalid_direction", f"Direction must be one of {', '.join(DIRECTIONS)}.")
        cond.append(P.direction == direction)

    total = db.scalar(select(func.count()).select_from(P).where(*cond))
    items = db.execute(
        select(P).where(*cond).order_by(P.captured_at.desc(), P.id.desc()).limit(limit).offset(offset)
    ).scalars().all()

    return {
        "session": session_info(session),
        "window": _window_info(window) if window else None,
        "total": _i(total),
        "limit": limit,
        "offset": offset,
        "pages": math.ceil(_i(total) / limit) if total else 0,
        "items": [_packet_dict(p) for p in items],
    }