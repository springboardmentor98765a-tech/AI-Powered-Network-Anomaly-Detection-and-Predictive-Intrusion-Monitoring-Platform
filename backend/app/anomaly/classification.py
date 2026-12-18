
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.anomaly.db_models import AccessDenial as A
from app.anomaly.ip_scope import classify_scope
from app.anomaly.new_ips import check_hours, list_new_ips
from app.anomaly.errors import AnomalyError
from app.monitoring.db_models import CapturedPacket as P

# ---------------------------------------------------------------- scale

BANDS = (
    ("informational", 0, 9),
    ("low", 10, 29),
    ("medium", 30, 49),
    ("high", 50, 79),
    ("critical", 80, 100),
)

ASSESSMENTS = {
    "informational": ("no_action", "Informational - no action needed"),
    "low": ("probably_normal", "Probably normal or a mistake - monitor"),
    "medium": ("suspicious", "Suspicious - review recommended"),
    "high": ("potentially_dangerous", "Potentially dangerous - requires investigation"),
    "critical": ("critical", "Critical - investigate immediately"),
}

BUCKET_SECONDS = 600
SWEEP_MIN_PORTS = 15
FANOUT_MIN_HOSTS = 40
NOT_HOST_TRAFFIC = ("broadcast_multicast", "link_layer")
MAX_LIMIT = 500


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: datetime) -> str:
    return _aware(value).isoformat()


def score_to_level(score: int) -> str:
    score = max(0, min(100, int(score)))
    for name, low, high in BANDS:
        if low <= score <= high:
            return name
    return "informational"


def _factor(name: str, points: int, reason: str) -> dict:
    return {"factor": name, "points": points, "reason": reason}


def _finding(
    finding_id, category, classification, source_ip, target_ip, factors, evidence,
    detected_at, summary, cap=None, likely_mistake=False,
) -> dict:
    score = sum(f["points"] for f in factors)
    if cap is not None:
        score = min(score, cap)
    score = max(0, min(100, score))
    level = score_to_level(score)
    key, label = ASSESSMENTS[level]
    if likely_mistake:
        key, label = "probably_mistake", "Likely a mistake - verify with the user"
    return {
        "id": finding_id,
        "category": category,
        "classification": classification,
        "source_ip": source_ip,
        "target_ip": target_ip,
        "risk_score": score,
        "risk_level": level,
        "assessment": key,
        "assessment_label": label,
        "likely_mistake": likely_mistake,
        "summary": summary,
        "evidence": evidence,
        "score_factors": factors,
        "detected_at": _iso(detected_at),
    }


_bucket = func.floor(func.extract("epoch", P.captured_at) / BUCKET_SECONDS).label("bucket_id")


def _bucket_start_iso(bucket_id) -> str:
    return datetime.fromtimestamp(int(bucket_id) * BUCKET_SECONDS, tz=timezone.utc).isoformat()


# ---------------------------------------------------------------- detectors

def _port_sweeps(db: Session, since: datetime) -> List[dict]:
    rows = db.execute(
        select(
            P.src_ip, P.dst_ip, _bucket,
            func.count(func.distinct(P.dst_port)).label("ports"),
            func.count().label("packets"),
            func.coalesce(func.sum(P.length), 0).label("bytes"),
            func.min(P.captured_at).label("first_at"),
            func.max(P.captured_at).label("last_at"),
        )
        .where(
            P.captured_at >= since, P.src_ip.isnot(None), P.dst_ip.isnot(None),
            P.dst_port.isnot(None), P.direction.notin_(NOT_HOST_TRAFFIC),
        )
        .group_by(P.src_ip, P.dst_ip, "bucket_id")
        .having(func.count(func.distinct(P.dst_port)) >= SWEEP_MIN_PORTS)
    ).all()

    best = {}
    for r in rows:
        key = (r.src_ip, r.dst_ip)
        if key not in best or r.ports > best[key].ports:
            best[key] = r

    findings = []
    for (src, dst), r in best.items():
        seconds = (_aware(r.last_at) - _aware(r.first_at)).total_seconds()
        ports = int(r.ports)
        factors = [
            _factor("Port sweep base", 35, f"One source reached {ports} different destination ports on one host."),
            _factor("Breadth", min(30, 10 + 2 * (ports - SWEEP_MIN_PORTS)), "More distinct ports means a wider probe."),
        ]
        if seconds <= 120:
            factors.append(_factor("Speed", 15, f"All within {round(seconds)} seconds."))
        elif seconds <= 600:
            factors.append(_factor("Speed", 8, f"Within {round(seconds)} seconds."))
        if classify_scope(src) == "public" and classify_scope(dst) in ("private", "link_local"):
            factors.append(_factor("External to internal", 10, "A public address contacted an internal host."))

        findings.append(_finding(
            f"port_sweep:{src}:{dst}:{int(r.bucket_id)}", "port_sweep", "Possible destination-port sweep",
            src, dst, factors,
            {
                "packet_count": int(r.packets), "total_bytes": int(r.bytes),
                "unique_destination_ports": ports, "observation_seconds": round(seconds),
                "bucket_start": _bucket_start_iso(r.bucket_id),
            },
            r.last_at,
            f"{src} sent {int(r.packets)} packets to {ports} different ports on {dst} within "
            f"{round(seconds)} seconds. This pattern is typical of port scanning, but a "
            "misconfigured service or a scanner you run yourself can look the same.",
        ))
    return findings


def _fan_outs(db: Session, since: datetime) -> List[dict]:
    rows = db.execute(
        select(
            P.src_ip, _bucket,
            func.count(func.distinct(P.dst_ip)).label("hosts"),
            func.count().label("packets"),
            func.coalesce(func.sum(P.length), 0).label("bytes"),
            func.min(P.captured_at).label("first_at"),
            func.max(P.captured_at).label("last_at"),
        )
        .where(
            P.captured_at >= since, P.src_ip.isnot(None), P.dst_ip.isnot(None),
            P.direction.notin_(NOT_HOST_TRAFFIC),
        )
        .group_by(P.src_ip, "bucket_id")
        .having(func.count(func.distinct(P.dst_ip)) >= FANOUT_MIN_HOSTS)
    ).all()

    best = {}
    for r in rows:
        if r.src_ip not in best or r.hosts > best[r.src_ip].hosts:
            best[r.src_ip] = r

    findings = []
    for src, r in best.items():
        hosts = int(r.hosts)
        seconds = (_aware(r.last_at) - _aware(r.first_at)).total_seconds()
        avg_per_host = round(int(r.packets) / hosts, 1)

        factors = [
            _factor("Fan-out base", 25, f"One source contacted {hosts} different hosts."),
            _factor(
                "Breadth",
                min(30, 10 + (hosts - FANOUT_MIN_HOSTS + 10) // 2),
                "More distinct hosts means a wider reach.",
            ),
        ]

        if avg_per_host <= 3:
            factors.append(_factor("Short contacts", 10, f"About {avg_per_host} packets per host, like probing."))

        if seconds <= 300:
            factors.append(_factor("Speed", 10, f"All within {round(seconds)} seconds."))

        findings.append(_finding(
            f"host_fanout:{src}:{int(r.bucket_id)}", "host_fanout", "High destination-host fan-out",
            src, None, factors,
            {
                "packet_count": int(r.packets), "total_bytes": int(r.bytes),
                "unique_destination_ips": hosts, "avg_packets_per_destination": avg_per_host,
                "observation_seconds": round(seconds), "bucket_start": _bucket_start_iso(r.bucket_id),
            },
            r.last_at,
            f"{src} communicated with {hosts} distinct destination IPs in one 10-minute period. "
            "This may be normal infrastructure activity (for example a browser reaching many "
            "content servers) or reconnaissance.",
        ))
    return findings


def _new_ip_findings(db: Session, hours: int) -> List[dict]:
    findings = []
    for item in list_new_ips(db, hours)["items"]:
        observations = item["source_observations"] + item["destination_observations"]
        factors = [_factor("First sighting", 10, "This address was not in the known-endpoint baseline.")]
        if item["scope"] == "public":
            factors.append(_factor("Public address", 10, "An external address, not part of the local network."))
        if observations >= 1000:
            factors.append(_factor("High volume", 8, f"{observations} packets observed."))
        elif observations >= 100:
            factors.append(_factor("Moderate volume", 4, f"{observations} packets observed."))

        findings.append(_finding(
            f"new_ip:{item['ip_address']}", "new_ip", "Newly observed IP address",
            item["ip_address"], None, factors,
            {
                "scope": item["scope"], "source_observations": item["source_observations"],
                "destination_observations": item["destination_observations"],
                "observed_bytes": item["observed_bytes"], "first_seen_at": item["first_seen_at"],
            },
            datetime.fromisoformat(item["first_seen_at"]),
            f"{item['ip_address']} ({item['scope']}) appeared for the first time. A new address "
            "is a first sighting, not proof of an attack; its score is capped below Medium.",
            cap=29,
        ))
    return findings


def _access_findings(db: Session, since: datetime) -> List[dict]:
    rows = db.execute(
        select(
            A.user_id, A.endpoint, func.count().label("attempts"),
            func.max(A.occurred_at).label("last_at"), func.max(A.client_ip).label("client_ip"),
            func.max(A.user_role).label("user_role"), func.max(A.required_roles).label("required"),
        )
        .where(A.occurred_at >= since)
        .group_by(A.user_id, A.endpoint)
    ).all()

    findings = []
    for r in rows:
        attempts = int(r.attempts)
        points = 12 if attempts == 1 else 22 if attempts == 2 else 35 if attempts <= 4 else 55
        mistake = attempts == 1
        factors = [_factor(
            "Role-based denials", points,
            f"{attempts} refused request(s) to a protected endpoint.",
        )]
        findings.append(_finding(
            f"access_denied:{r.user_id}:{r.endpoint}",
            "access_denied",
            "Possible user error" if mistake else "Unauthorized access attempt",
            r.client_ip, None, factors,
            {
                "attempts": attempts, "endpoint": r.endpoint, "user_id": r.user_id,
                "user_role": r.user_role, "required_roles": r.required, "client_ip": r.client_ip,
            },
            r.last_at,
            f"A user with role '{r.user_role}' was refused {attempts} time(s) at {r.endpoint}. "
            + ("A single denial is often a mistake such as clicking a page they cannot use."
               if mistake else "Repeated attempts above the user's role deserve a review."),
            likely_mistake=mistake,
        ))
    return findings


# ---------------------------------------------------------------- public API

def classify_findings(db: Session, hours: int = 1, limit: int = 100) -> dict:
    check_hours(hours)
    try:
        limit = max(1, min(int(limit), MAX_LIMIT))
    except (TypeError, ValueError):
        raise AnomalyError("invalid_limit", "Limit must be a number.")

    since = _now() - timedelta(hours=hours)
    findings = (
        _port_sweeps(db, since) + _fan_outs(db, since)
        + _new_ip_findings(db, hours) + _access_findings(db, since)
    )
    findings.sort(key=lambda f: (f["risk_score"], f["detected_at"]), reverse=True)

    by_level = {name: 0 for name, _, _ in BANDS}
    by_category: dict = {}
    for f in findings:
        by_level[f["risk_level"]] += 1
        by_category[f["category"]] = by_category.get(f["category"], 0) + 1

    return {
        "window_hours": hours,
        "scale": [{"level": n, "min": lo, "max": hi} for n, lo, hi in BANDS],
        "summary": {
            "total": len(findings),
            "by_level": by_level,
            "by_category": by_category,
            "highest_score": findings[0]["risk_score"] if findings else 0,
        },
        "returned": min(len(findings), limit),
        "findings": findings[:limit],
        "note": (
            "Scores are explainable rules (0-100), not machine learning. A high score means "
            "'worth investigating', not 'confirmed attack'. Packet payloads are never read."
        ),
    }
