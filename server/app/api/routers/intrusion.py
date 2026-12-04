from collections import defaultdict
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.audit import log_audit_event
from app.api.dependencies import get_current_user, require_roles
from app.database import get_db
from app.models import AnomalyRecord, IntrusionForecast, NetworkFlow, User
from app.schemas import (
    IntrusionForecastRow,
    IntrusionMitigationAction,
    IntrusionOverviewResponse,
    VectorBaselineItem,
)

router = APIRouter(prefix="/api/intrusion", tags=["Predictive Intrusion Monitoring"])

PRIVILEGED_PORTS = {22, 23, 445, 3389, 5432, 6379}


def _recompute_forecasts(db: Session) -> None:
    flows = db.query(NetworkFlow).order_by(NetworkFlow.timestamp.asc()).all()
    if not flows:
        return

    anomalies_by_ip: dict[str, list[AnomalyRecord]] = defaultdict(list)
    for rec in db.query(AnomalyRecord).all():
        anomalies_by_ip[rec.source_ip].append(rec)

    src_counts = defaultdict(int)
    for f in flows:
        src_counts[f.source_ip] += 1

    try:
        db.query(IntrusionForecast).delete(synchronize_session=False)
        db.flush()

        created: list[IntrusionForecast] = []
        for f in flows:
            related_anoms = anomalies_by_ip.get(f.source_ip, [])
            max_risk = max((a.risk_score for a in related_anoms), default=25)
            has_unauth = any(a.unauthorized_clearance for a in related_anoms)
            has_new_ip = any(a.is_new_ip for a in related_anoms)

            plen = f.packet_length or 64
            is_syn = bool(f.flag and "SYN" in f.flag.upper())
            port = f.destination_port or 0

            if f.protocol == "TCP" and is_syn:
                vector = "SYN Flood / Reconnaissance Sweep"
                action = "Rate-limit half-open TCP handshakes & inspect edge ACLs"
                window = "Next 5 Mins"
            elif port in PRIVILEGED_PORTS or has_unauth:
                vector = f"Privileged Port Lateral Movement (Port {port})"
                action = "Enforce jump-host MFA & isolate target subnet segment"
                window = "Next 10 Mins"
            elif plen > 3200:
                vector = "High-Volume Data Exfiltration / Tunnel"
                action = "Throttle egress flow & capture deep packet payload sample"
                window = "Next 15 Mins"
            elif f.protocol in {"DNS", "ICMP", "ARP"}:
                vector = "Control-Plane / Spoofing Probe"
                action = "Verify ARP/DNS bindings & monitor gateway counters"
                window = "Next 30 Mins"
            else:
                vector = "Anomalous Stateful Session Drift"
                action = "Correlate session tokens & monitor source velocity"
                window = "Next 30 Mins"

            prob = 12.0 + (max_risk * 0.52) + min(src_counts[f.source_ip] * 3.5, 18.0)
            if has_unauth:
                prob += 14.0
            if has_new_ip:
                prob += 8.0
            if f.status != "NORMAL":
                prob += 10.0
            prob = round(min(max(prob, 5.0), 99.0), 1)

            if prob >= 72.0:
                tier = "CRITICAL_INTRUSION"
            elif prob >= 42.0:
                tier = "ELEVATED_PROBE"
            else:
                tier = "WATCHLIST"

            rationale = (
                f"Projected {prob}% intrusion likelihood ({tier}) from {f.source_ip} -> "
                f"{f.target_ip if hasattr(f, 'target_ip') else f.destination_ip}:{port} "
                f"via {vector} (peak anomaly risk {max_risk}/100, {src_counts[f.source_ip]} flows)."
            )

            created.append(
                IntrusionForecast(
                    source_ip=f.source_ip,
                    target_ip=f.destination_ip,
                    target_port=port,
                    protocol=f.protocol,
                    attack_vector=vector,
                    intrusion_probability=prob,
                    predicted_window=window,
                    severity_tier=tier,
                    recommended_action=action,
                    mitigation_status="OPEN",
                    forecast_rationale=rationale,
                    predicted_at=datetime.utcnow(),
                )
            )

        db.add_all(created)
        db.commit()
    except Exception:
        db.rollback()
        raise


def _to_row(item: IntrusionForecast) -> IntrusionForecastRow:
    return IntrusionForecastRow(
        id=item.id,
        source_ip=item.source_ip,
        target_ip=item.target_ip,
        target_port=item.target_port,
        protocol=item.protocol,
        attack_vector=item.attack_vector,
        intrusion_probability=item.intrusion_probability,
        predicted_window=item.predicted_window,
        severity_tier=item.severity_tier,
        recommended_action=item.recommended_action,
        mitigation_status=item.mitigation_status,
        forecast_rationale=item.forecast_rationale,
    )


@router.get("/overview", response_model=IntrusionOverviewResponse)
def get_intrusion_overview(
    refresh: bool = Query(False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if refresh or db.query(IntrusionForecast).count() == 0:
        _recompute_forecasts(db)

    records = (
        db.query(IntrusionForecast)
        .order_by(IntrusionForecast.intrusion_probability.desc(), IntrusionForecast.id.desc())
        .all()
    )
    forecasts = [_to_row(r) for r in records]
    escalations = [f for f in forecasts if f.severity_tier != "WATCHLIST"]

    vec_stats = defaultdict(
        lambda: {"count": 0, "prob_sum": 0.0, "proto": "TCP", "port": 0}
    )
    for f in forecasts:
        st = vec_stats[f.attack_vector]
        st["count"] += 1
        st["prob_sum"] += f.intrusion_probability
        st["proto"] = f.protocol
        st["port"] = f.target_port

    vector_baselines: list[VectorBaselineItem] = []
    for vec, st in sorted(vec_stats.items(), key=lambda x: x[1]["count"], reverse=True):
        avg_p = round(st["prob_sum"] / max(st["count"], 1), 1)
        trend = "Rising Threat" if avg_p >= 65 else ("Moderate Drift" if avg_p >= 35 else "Contained")
        vector_baselines.append(
            VectorBaselineItem(
                vector_key=f"VEC-{vec[:18]}",
                attack_vector=vec,
                protocol=st["proto"],
                common_port=st["port"],
                observed_flows=st["count"],
                avg_probability=avg_p,
                trend_label=trend,
            )
        )

    return IntrusionOverviewResponse(
        forecasts=forecasts,
        escalations=escalations,
        vector_baselines=vector_baselines,
        mitigations=forecasts,
    )


@router.post("/forecasts/{forecast_id}/mitigate", response_model=IntrusionForecastRow)
def resolve_forecast_mitigation(
    forecast_id: int,
    body: IntrusionMitigationAction,
    current_user: User = Depends(require_roles(["Team Lead", "Administrator", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    decision = body.decision.upper()
    if decision not in {"MITIGATE", "IGNORE"}:
        raise HTTPException(status_code=400, detail="Decision must be MITIGATE or IGNORE")

    item = db.query(IntrusionForecast).filter(IntrusionForecast.id == forecast_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Intrusion forecast not found")

    item.mitigation_status = "MITIGATED" if decision == "MITIGATE" else "IGNORED"
    db.commit()
    db.refresh(item)

    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action=f"INTRUSION_FORECAST_{item.mitigation_status}",
        target_type="INTRUSION_FORECAST",
        status="SUCCESS",
        details={
            "forecast_id": item.id,
            "source_ip": item.source_ip,
            "status": item.mitigation_status,
            "note": body.note or "",
        },
    )
    return _to_row(item)