# NetShield AI — Analytics dashboard data and threat intelligence reports
# Developed by Krish | SKK Projects
from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import Integer, case, cast, extract, func
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user
from app.database import get_db, utcnow
from app.services.threat_intel import lookup

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])


def _since(minutes: int):
    return utcnow() - timedelta(minutes=minutes)


def _recent(db: Session, minutes: int, *columns):
    """Query only the columns we need for flows in the time window (fast on large tables)."""
    flow = models.TrafficFlow
    return db.query(*columns).filter(flow.timestamp >= _since(minutes))


IS_ATTACK = case((models.TrafficFlow.predicted_attack != "BENIGN", 1), else_=0)
IS_ANOMALY = case((models.TrafficFlow.is_anomaly.is_(True), 1), else_=0)
IS_INTEL_HIT = case((models.TrafficFlow.threat_intel_hit.is_(True), 1), else_=0)


def count_per_bucket(db: Session, start, bucket_minutes: int, buckets: int) -> list[dict]:
    """Flows, attacks and anomalies per time slot. The database does the counting, so the
    dashboard stays fast even when many people have it open."""
    flow, seconds = models.TrafficFlow, bucket_minutes * 60
    start_second = int(start.replace(tzinfo=timezone.utc).timestamp())
    slot = ((cast(extract("epoch", flow.timestamp), Integer) - start_second) // seconds).label("slot")
    rows = (db.query(slot, func.count(flow.id), func.sum(IS_ATTACK), func.sum(IS_ANOMALY))
            .filter(flow.timestamp >= start).group_by(slot).all())
    data = [{"time": (start + timedelta(minutes=bucket_minutes * i)).isoformat(), "total": 0, "attacks": 0,
             "anomalies": 0} for i in range(buckets)]
    for index, total, attacks, anomalies in rows:
        entry = data[max(0, min(int(index), buckets - 1))]
        entry["total"] += int(total)
        entry["attacks"] += int(attacks)
        entry["anomalies"] += int(anomalies)
    return data


@router.get("/overview")
def overview(minutes: int = Query(60, ge=1, le=10080), db: Session = Depends(get_db),
             _=Depends(get_current_user)):
    """Headline numbers. Counting happens inside the database, not in Python."""
    flow = models.TrafficFlow
    total, attacks, anomalies, intel_hits, avg_risk = _recent(
        db, minutes,
        func.count(flow.id), func.coalesce(func.sum(IS_ATTACK), 0), func.coalesce(func.sum(IS_ANOMALY), 0),
        func.coalesce(func.sum(IS_INTEL_HIT), 0), func.avg(flow.risk_score),
    ).one()
    open_alerts = db.query(models.Alert).filter(models.Alert.status == "open")
    return {
        "minutes": minutes,
        "total_flows": int(total or 0),
        "attack_flows": int(attacks or 0),
        "anomalies": int(anomalies or 0),
        "threat_intel_hits": int(intel_hits or 0),
        "avg_risk": round(float(avg_risk), 1) if total else 0,
        "open_alerts": open_alerts.count(),
        "critical_open_alerts": open_alerts.filter(models.Alert.severity == "Critical").count(),
        "open_incidents": db.query(models.Incident).filter(models.Incident.status != "closed").count(),
        "attack_share": round(int(attacks or 0) / total, 3) if total else 0,
    }


@router.get("/timeline")
def timeline(minutes: int = Query(120, ge=1, le=10080), bucket: int = Query(5, ge=1, le=1440),
             db: Session = Depends(get_db), _=Depends(get_current_user)):
    """Traffic vs attacks over time, in buckets of `bucket` minutes."""
    start = _since(minutes)
    return count_per_bucket(db, start, bucket, max(1, minutes // bucket))


@router.get("/attack-types")
def attack_types(minutes: int = Query(120, ge=1, le=10080), db: Session = Depends(get_db),
                 _=Depends(get_current_user)):
    flow = models.TrafficFlow
    rows = (_recent(db, minutes, flow.predicted_attack, func.count(flow.id))
            .filter(flow.predicted_attack != "BENIGN").group_by(flow.predicted_attack).all())
    return {attack: int(count) for attack, count in rows}


@router.get("/severity")
def severity(minutes: int = Query(120, ge=1, le=10080), db: Session = Depends(get_db),
             _=Depends(get_current_user)):
    rows = (db.query(models.Alert.severity, func.count(models.Alert.id))
            .filter(models.Alert.created_at >= _since(minutes)).group_by(models.Alert.severity).all())
    counts = dict(rows)
    return {k: int(counts.get(k, 0)) for k in ("Low", "Medium", "High", "Critical")}


@router.get("/threat-intel")
def threat_intel(minutes: int = Query(1440, ge=1, le=10080), db: Session = Depends(get_db),
                 _=Depends(get_current_user)):
    """Top attackers (with reputation), top targets and attack trend data."""
    flow = models.TrafficFlow
    attacks = _recent(db, minutes, flow.id).filter(flow.predicted_attack != "BENIGN")
    total_attacks = attacks.count()
    known_bad = attacks.filter(flow.threat_intel_hit.is_(True)).count()

    top_sources = (_recent(db, minutes, flow.src_ip, func.count(flow.id).label("n"), func.max(flow.risk_score))
                   .filter(flow.predicted_attack != "BENIGN")
                   .group_by(flow.src_ip).order_by(func.count(flow.id).desc()).limit(10).all())
    top_attackers = []
    for ip, n, max_risk in top_sources:
        main_attack = (_recent(db, minutes, flow.predicted_attack, func.count(flow.id).label("n"))
                       .filter(flow.src_ip == ip, flow.predicted_attack != "BENIGN")
                       .group_by(flow.predicted_attack).order_by(func.count(flow.id).desc()).first())
        rep = lookup(ip)
        top_attackers.append({
            "ip": ip, "attacks": int(n), "max_risk": int(max_risk or 0),
            "main_attack": main_attack[0] if main_attack else "-",
            "reputation": rep["tag"] if rep else "Unknown", "country": rep["country"] if rep else "-",
        })

    top_targets = (_recent(db, minutes, flow.dst_ip, flow.dst_port, func.count(flow.id))
                   .filter(flow.predicted_attack != "BENIGN")
                   .group_by(flow.dst_ip, flow.dst_port).order_by(func.count(flow.id).desc()).limit(10).all())
    return {
        "minutes": minutes, "total_attacks": total_attacks,
        "top_attackers": top_attackers,
        "top_targets": [{"target": f"{ip}:{port}", "attacks": int(n)} for ip, port, n in top_targets],
        "known_bad_hits": known_bad,
    }


@router.get("/report", response_class=PlainTextResponse)
def threat_report(minutes: int = Query(1440, ge=1, le=10080), db: Session = Depends(get_db), user=Depends(get_current_user)):
    """Downloadable threat intelligence report (Markdown text)."""
    ov = overview(minutes, db, user)
    ti = threat_intel(minutes, db, user)
    types = attack_types(minutes, db, user)
    sev = severity(minutes, db, user)
    lines = [
        "# NetShield AI — Threat Intelligence Report",
        f"Generated: {utcnow().isoformat(timespec='seconds')} UTC | Window: last {minutes} minutes",
        f"Prepared for: {user.full_name or user.username}", "",
        "## Summary",
        f"- Flows analysed: {ov['total_flows']}",
        f"- Attack flows: {ov['attack_flows']} ({ov['attack_share'] * 100:.1f}%)",
        f"- Anomalies: {ov['anomalies']}",
        f"- Known-bad IP hits: {ov['threat_intel_hits']}",
        f"- Open alerts: {ov['open_alerts']} (critical: {ov['critical_open_alerts']})", "",
        "## Alerts by severity", *[f"- {k}: {v}" for k, v in sev.items()], "",
        "## Attack types", *[f"- {k}: {v}" for k, v in sorted(types.items(), key=lambda x: -x[1])], "",
        "## Top attackers", "| IP | Attacks | Main attack | Reputation | Max risk |", "|---|---|---|---|---|",
        *[f"| {a['ip']} | {a['attacks']} | {a['main_attack']} | {a['reputation']} | {a['max_risk']} |"
          for a in ti["top_attackers"]], "",
        "## Most targeted services", *[f"- {t['target']}: {t['attacks']} attacks" for t in ti["top_targets"]],
        "", "---", "NetShield AI | Developed by Krish | SKK Projects",
    ]
    return "\n".join(lines) + "\n"
