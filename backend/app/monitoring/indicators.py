import math
import statistics
from datetime import datetime, timedelta, timezone
from typing import NamedTuple, Optional

from sqlalchemy import extract, func, select
from sqlalchemy.orm import Session

from app.monitoring import analytics as an
from app.monitoring.db_models import CapturedPacket as P

# ---------------- the rules (all in one place, so they can be explained and tuned) ----------------

WARMUP_SECONDS = 60            # a session needs this much history before anything is judged
BASELINE_SECONDS = 60          # "typical" = the median of the previous minute

SPIKE_MIN_BYTES = 200_000      # a spike must also be at least this many bytes in one second
SPIKE_RATIO = 4.0              # ...and at least this many times the typical level
SPIKE_MAD_K = 6.0              # ...and clearly outside the normal variation

BURST_RATIO = 5.0
BURST_MIN_PACKETS = {"icmp_burst": 20, "dns_burst": 60}   # packets per second

MERGE_GAP_SECONDS = 2          # up to this many quiet seconds inside one event

SHIFT_RECENT_SECONDS = 60      # "latest minute"
SHIFT_BASELINE_SECONDS = 300   # compared with up to the 5 minutes before it
SHIFT_MIN_BASELINE_SECONDS = 120
SHIFT_MIN_PACKETS = 200        # packets needed in the latest minute
SHIFT_MIN_BASELINE_PACKETS = 100
SHIFT_DELTA_POINTS = 30.0      # percentage points

NEW_PROTOCOL_MIN_PACKETS = 5

SCAN_BUCKET_SECONDS = 10
SCAN_MIN_PORTS = 30            # distinct ports on one host
SWEEP_MIN_HOSTS = 50           # distinct hosts

MAX_PER_KIND = 20
MAX_INDICATORS = 100

KINDS = (
    "traffic_spike", "icmp_burst", "dns_burst", "protocol_shift",
    "new_protocol", "port_scan_pattern", "host_sweep_pattern",
)

NOTE = (
    "For investigation only. Unusual traffic is not the same as malicious traffic: "
    "large downloads, video calls and software updates can look like this too."
)

BURSTS = (
    ("icmp_burst", "ICMP burst", "ICMP (ping-type) packets", P.transport.in_(("ICMP", "ICMPv6"))),
    ("dns_burst", "DNS burst", "DNS packets", P.protocol == "DNS"),
)


class _Hit(NamedTuple):
    t: int               # the second (seconds since 1970)
    observed: float
    baseline: float
    threshold: float


# ---------------- small helpers ----------------

def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _dt(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def _fmt_bytes(value: float) -> str:
    value = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1000 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1000
    return f"{value:.1f} GB"


def thresholds() -> dict:
    """The rules, for transparency. The dashboard can show them next to the indicators."""
    return {
        "warmup_seconds": WARMUP_SECONDS,
        "baseline_seconds": BASELINE_SECONDS,
        "merge_gap_seconds": MERGE_GAP_SECONDS,
        "spike": {
            "min_bytes_per_second": SPIKE_MIN_BYTES,
            "ratio_to_typical": SPIKE_RATIO,
            "variation_multiplier": SPIKE_MAD_K,
        },
        "burst": {
            "icmp_min_packets_per_second": BURST_MIN_PACKETS["icmp_burst"],
            "dns_min_packets_per_second": BURST_MIN_PACKETS["dns_burst"],
            "ratio_to_typical": BURST_RATIO,
        },
        "protocol_shift": {
            "latest_seconds": SHIFT_RECENT_SECONDS,
            "compared_with_seconds": SHIFT_BASELINE_SECONDS,
            "min_packets": SHIFT_MIN_PACKETS,
            "increase_points": SHIFT_DELTA_POINTS,
        },
        "new_protocol": {"min_packets": NEW_PROTOCOL_MIN_PACKETS},
        "scan": {
            "bucket_seconds": SCAN_BUCKET_SECONDS,
            "min_ports_on_one_host": SCAN_MIN_PORTS,
            "min_hosts": SWEEP_MIN_HOSTS,
        },
    }


def _indicator(kind, title, start, end, observed, baseline, threshold, unit, explanation, details, key="") -> dict:
    return {
        "id": f"{kind}:{int(start)}:{key}",
        "kind": kind,
        "title": title,
        "start": _dt(start),
        "end": _dt(end),
        "observed": round(float(observed), 2),
        "baseline": round(float(baseline), 2),
        "threshold": round(float(threshold), 2),
        "unit": unit,
        "explanation": explanation,
        "details": details,
        "note": NOTE,
    }


# ---------------- time range to evaluate ----------------

def _eval_range(session, w: an.Window) -> tuple[int, int, int]:
    """
    data_start: the first full second of the session.
    first, last: the first and last COMPLETE second to judge.
    A running session skips the newest seconds, because packets are saved in batches.
    """
    data_start = math.ceil(_aware(session.started_at).timestamp())
    first = max(math.ceil(w.start.timestamp()), data_start)
    lag = an.SAVE_LAG_SECONDS if w.running else 0
    last = math.floor((w.end - timedelta(seconds=lag)).timestamp()) - 1
    return data_start, first, last


# ---------------- per-second series and spike finding ----------------

def _series(db: Session, session_id: int, start_epoch: int, end_epoch: int, extra=None):
    """Packets and bytes per second for the seconds start_epoch..end_epoch (inclusive)."""
    sec = func.floor(extract("epoch", P.captured_at)).label("s")
    query = select(sec, func.count(), func.coalesce(func.sum(P.length), 0)).where(
        P.session_id == session_id,
        P.captured_at >= _dt(start_epoch),
        P.captured_at < _dt(end_epoch + 1),
    )
    if extra is not None:
        query = query.where(extra)
    packets: dict[int, int] = {}
    size: dict[int, int] = {}
    for s, n, b in db.execute(query.group_by(sec)):
        packets[int(s)] = int(n)
        size[int(s)] = int(b or 0)
    return packets, size


def _find_hits(series, first, last, data_start, min_abs, threshold_fn) -> list[_Hit]:
    """
    A second is a hit when it is above the minimum AND above the threshold derived from the
    previous BASELINE_SECONDS. Seconds before the session had a full baseline are never judged.
    """
    hits: list[_Hit] = []
    lo = max(first, data_start + BASELINE_SECONDS)
    for t in range(lo, last + 1):
        observed = series.get(t, 0)
        if observed < min_abs:
            continue                              # cheap check first: most seconds stop here
        window = [series.get(e, 0) for e in range(t - BASELINE_SECONDS, t)]
        median = statistics.median(window)
        mad = statistics.median(abs(x - median) for x in window)
        threshold = threshold_fn(median, mad)
        if observed > threshold:
            hits.append(_Hit(t, observed, median, threshold))
    return hits


def _runs(hits: list[_Hit]) -> list[list[_Hit]]:
    """Merge hits that are only a second or two apart into one event."""
    runs: list[list[_Hit]] = []
    for hit in hits:
        if runs and hit.t - runs[-1][-1].t <= MERGE_GAP_SECONDS + 1:
            runs[-1].append(hit)
        else:
            runs.append([hit])
    return runs


def _spike_threshold(median: float, mad: float) -> float:
    return max(SPIKE_MIN_BYTES, SPIKE_RATIO * max(median, 1.0), median + SPIKE_MAD_K * 1.4826 * mad)


def _burst_threshold(min_packets: int):
    return lambda median, mad: max(min_packets, BURST_RATIO * max(median, 1.0))


def _contributors(db: Session, session, start: int, end: int, extra=None) -> dict:
    """Who and what produced the traffic in [start, end): the 'why' behind an indicator."""
    cond = [P.session_id == session.id, P.captured_at >= _dt(start), P.captured_at < _dt(end)]
    if extra is not None:
        cond.append(extra)
    size = func.coalesce(func.sum(P.length), 0)

    def top(column):
        row = db.execute(
            select(column, size).where(*cond, column.is_not(None)).group_by(column).order_by(size.desc(), column).limit(1)
        ).first()
        return (row[0], int(row[1])) if row else (None, 0)

    protocol, _ = top(P.protocol)
    source, source_bytes = top(P.src_ip)
    by_direction = {d: int(v) for d, v in db.execute(select(P.direction, size).where(*cond).group_by(P.direction))}
    b_in, b_out = by_direction.get("incoming", 0), by_direction.get("outgoing", 0)
    return {
        "top_protocol": protocol,
        "top_source": source,
        "top_source_bytes": source_bytes,
        "bytes_in": b_in,
        "bytes_out": b_out,
        "dominant_direction": "incoming" if b_in > b_out else "outgoing" if b_out > b_in else "mixed",
    }


# ---------------- the indicators ----------------

def _spikes(db, session, data_start, first, last) -> list[dict]:
    _, size = _series(db, session.id, max(data_start, first - BASELINE_SECONDS), last)
    hits = _find_hits(size, first, last, data_start, SPIKE_MIN_BYTES, _spike_threshold)
    out = []
    for run in _runs(hits)[-MAX_PER_KIND:]:
        start, end = run[0].t, run[-1].t + 1
        peak = max(run, key=lambda h: h.observed)
        total = sum(size.get(e, 0) for e in range(start, end))
        who = _contributors(db, session, start, end)
        ratio = peak.observed / max(peak.baseline, 1.0)
        explanation = (
            f"Traffic reached {_fmt_bytes(peak.observed)}/s, about {ratio:.1f} times the recent typical level "
            f"of {_fmt_bytes(peak.baseline)}/s (flagged above {_fmt_bytes(peak.threshold)}/s). "
            f"Mostly {who['top_protocol']}, {who['dominant_direction']}, mainly from {who['top_source']}."
        )
        out.append(_indicator(
            "traffic_spike", "Traffic spike", start, end, peak.observed, peak.baseline, peak.threshold,
            "bytes/s", explanation,
            {**who, "total_bytes": total, "duration_seconds": end - start, "ratio": round(ratio, 1)},
        ))
    return out


def _bursts(db, session, data_start, first, last) -> list[dict]:
    out = []
    for kind, title, label, cond in BURSTS:
        packets, _ = _series(db, session.id, max(data_start, first - BASELINE_SECONDS), last, extra=cond)
        min_packets = BURST_MIN_PACKETS[kind]
        hits = _find_hits(packets, first, last, data_start, min_packets, _burst_threshold(min_packets))
        for run in _runs(hits)[-MAX_PER_KIND:]:
            start, end = run[0].t, run[-1].t + 1
            peak = max(run, key=lambda h: h.observed)
            total = sum(packets.get(e, 0) for e in range(start, end))
            who = _contributors(db, session, start, end, extra=cond)
            explanation = (
                f"{label} reached {peak.observed:.0f} per second, against a typical {peak.baseline:.0f} per second "
                f"(flagged above {peak.threshold:.0f}). Mostly from {who['top_source']}."
            )
            out.append(_indicator(
                kind, title, start, end, peak.observed, peak.baseline, peak.threshold, "packets/s", explanation,
                {**who, "total_packets": total, "duration_seconds": end - start},
            ))
    return out


def _protocol_shift(db, session, data_start, last) -> list[dict]:
    """Compares the latest minute with the minutes before it. Only increases are flagged."""
    end = last + 1
    recent_start = end - SHIFT_RECENT_SECONDS
    base_start = max(data_start, recent_start - SHIFT_BASELINE_SECONDS)
    if recent_start - base_start < SHIFT_MIN_BASELINE_SECONDS:
        return []

    def counts(a: int, b: int) -> dict:
        rows = db.execute(
            select(P.protocol, func.count())
            .where(P.session_id == session.id, P.captured_at >= _dt(a), P.captured_at < _dt(b))
            .group_by(P.protocol)
        ).all()
        return {name: int(n) for name, n in rows}

    recent, base = counts(recent_start, end), counts(base_start, recent_start)
    recent_total, base_total = sum(recent.values()), sum(base.values())
    if recent_total < SHIFT_MIN_PACKETS or base_total < SHIFT_MIN_BASELINE_PACKETS:
        return []

    out = []
    for name, n in sorted(recent.items(), key=lambda kv: -kv[1]):
        share = n * 100 / recent_total
        before = base.get(name, 0) * 100 / base_total
        if share - before >= SHIFT_DELTA_POINTS:
            explanation = (
                f"{name} made up {share:.1f}% of packets in the latest minute, compared with {before:.1f}% "
                f"over the previous minutes (flagged at an increase of {SHIFT_DELTA_POINTS:.0f} points)."
            )
            out.append(_indicator(
                "protocol_shift", "Protocol share shift", recent_start, end, share, before,
                before + SHIFT_DELTA_POINTS, "% of packets", explanation,
                {"protocol": name, "packets_recent": n, "packets_in_latest_minute": recent_total}, key=name,
            ))
    return out[:MAX_PER_KIND]


def _new_protocols(db, session, w: an.Window) -> list[dict]:
    after = _aware(session.started_at) + timedelta(seconds=WARMUP_SECONDS)
    first_seen = func.min(P.captured_at)
    rows = db.execute(
        select(P.protocol, first_seen, func.count(), func.coalesce(func.sum(P.length), 0))
        .where(P.session_id == session.id, P.captured_at <= w.end + an.SLACK)
        .group_by(P.protocol)
        .having(first_seen >= after, first_seen >= w.start, func.count() >= NEW_PROTOCOL_MIN_PACKETS)
        .order_by(first_seen.desc())
        .limit(MAX_PER_KIND)
    ).all()

    out = []
    for name, seen, n, nbytes in rows:
        start = _aware(seen).timestamp()
        explanation = (
            f"{name} was not seen during the first minute of monitoring. It appeared later and now has {n} packets "
            f"({_fmt_bytes(nbytes)})."
        )
        out.append(_indicator(
            "new_protocol", "New protocol", start, start, n, 0, NEW_PROTOCOL_MIN_PACKETS, "packets", explanation,
            {"protocol": name, "packets": int(n), "bytes": int(nbytes), "first_seen": _aware(seen)}, key=name,
        ))
    return out


def _scan_patterns(db, session, first, last) -> list[dict]:
    """
    Counts connection ATTEMPTS only: TCP packets with SYN set and ACK not set.
    Replies from a busy server are never counted.
    """
    bucket = (func.floor(extract("epoch", P.captured_at) / SCAN_BUCKET_SECONDS) * SCAN_BUCKET_SECONDS).label("b")
    syn_only = P.tcp_flags.op("&")(0x12) == 0x02
    common = [
        P.session_id == session.id,
        P.captured_at >= _dt(first),
        P.captured_at < _dt(last + 1),
        syn_only,
        P.src_ip.is_not(None),
        P.dst_ip.is_not(None),
    ]
    local = set(session.local_addresses or [])
    out = []

    ports = db.execute(
        select(bucket, P.src_ip, P.dst_ip, func.count(func.distinct(P.dst_port)), func.count())
        .where(*common, P.dst_port.is_not(None))
        .group_by(bucket, P.src_ip, P.dst_ip)
        .having(func.count(func.distinct(P.dst_port)) >= SCAN_MIN_PORTS)
        .order_by(bucket.desc())
        .limit(MAX_PER_KIND)
    ).all()
    for b, src, dst, n_ports, n_packets in ports:
        is_local = src in local
        who = "This computer" if is_local else src
        explanation = (
            f"{who} sent connection attempts (SYN packets) to {n_ports} different ports on {dst} within "
            f"{SCAN_BUCKET_SECONDS} seconds (flagged at {SCAN_MIN_PORTS} or more). A wide spread of ports can "
            f"indicate port scanning, but some tools and applications do this normally."
        )
        out.append(_indicator(
            "port_scan_pattern", "Many ports contacted", float(b), float(b) + SCAN_BUCKET_SECONDS,
            n_ports, 0, SCAN_MIN_PORTS, "ports", explanation,
            {"src_ip": src, "dst_ip": dst, "packets": int(n_packets), "source_is_local": is_local}, key=f"{src}>{dst}",
        ))

    hosts = db.execute(
        select(bucket, P.src_ip, func.count(func.distinct(P.dst_ip)), func.count())
        .where(*common, P.direction.not_in(("broadcast_multicast", "link_layer")))
        .group_by(bucket, P.src_ip)
        .having(func.count(func.distinct(P.dst_ip)) >= SWEEP_MIN_HOSTS)
        .order_by(bucket.desc())
        .limit(MAX_PER_KIND)
    ).all()
    for b, src, n_hosts, n_packets in hosts:
        is_local = src in local
        who = "This computer" if is_local else src
        explanation = (
            f"{who} started connections to {n_hosts} different hosts within {SCAN_BUCKET_SECONDS} seconds "
            f"(flagged at {SWEEP_MIN_HOSTS} or more). This can indicate a host sweep, but a busy web page or "
            f"application can also open many connections."
        )
        out.append(_indicator(
            "host_sweep_pattern", "Many hosts contacted", float(b), float(b) + SCAN_BUCKET_SECONDS,
            n_hosts, 0, SWEEP_MIN_HOSTS, "hosts", explanation,
            {"src_ip": src, "hosts": int(n_hosts), "packets": int(n_packets), "source_is_local": is_local}, key=src,
        ))
    return out


# ---------------- entry point ----------------

def indicators(db: Session, session_id: int, minutes: Optional[int] = None) -> dict:
    session = an.get_session(db, session_id)
    w = an.resolve_window(session, minutes)
    data_start, first, last = _eval_range(session, w)
    ready = last >= data_start + BASELINE_SECONDS

    found: list[dict] = []
    if ready:
        found += _spikes(db, session, data_start, first, last)
        found += _bursts(db, session, data_start, first, last)
        found += _protocol_shift(db, session, data_start, last)
        found += _new_protocols(db, session, w)
        found += _scan_patterns(db, session, first, last)

    found.sort(key=lambda i: i["start"], reverse=True)
    found = found[:MAX_INDICATORS]
    by_kind = {kind: 0 for kind in KINDS}
    for item in found:
        by_kind[item["kind"]] += 1

    elapsed = max(0, int((w.end - _aware(session.started_at)).total_seconds()))
    return {
        "session": an.session_info(session),
        "window": an._window_info(w),
        "status": "ready" if ready else "warming_up",
        "warmup": {"required_seconds": WARMUP_SECONDS, "elapsed_seconds": elapsed},
        "count": len(found),
        "by_kind": by_kind,
        "indicators": found,
        "thresholds": thresholds(),
        "note": NOTE,
    }