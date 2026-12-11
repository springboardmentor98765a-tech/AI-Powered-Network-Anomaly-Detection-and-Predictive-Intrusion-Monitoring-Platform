from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.api.audit import log_audit_event
from app.api.dependencies import get_current_user, require_roles
from app.database import get_db
from app.models import AnomalyRecord, IntrusionForecast, NetworkFlow, SecurityAlert, User
from app.schemas import (
    AlertNotificationLog,
    AlertOverviewResponse,
    AlertTriageAction,
    SecurityAlertRow,
)

router = APIRouter(prefix="/api/alerts", tags=["Alert Management"])

RESTRICTED_CLEARANCE_PORTS = {22, 23, 445, 3389, 5432, 6379}
BASELINE_KNOWN_IPS = {
    "192.168.1.1",
    "192.168.1.10",
    "192.168.1.15",
    "192.168.1.18",
    "192.168.1.22",
    "104.21.44.12",
    "8.8.8.8",
    "1.1.1.1",
    "172.217.16.14",
    "45.33.32.156",
}


def _score_to_tier(score: int) -> str:
    if score >= 80:
        return "P1"
    if score >= 55:
        return "P2"
    if score >= 30:
        return "P3"
    return "P4"


def _sync_alerts_from_telemetry(db: Session) -> None:
    existing_rows = db.query(SecurityAlert).all()
    existing_keys = {
        (r.source_ip, r.target_ip, r.port, r.category) for r in existing_rows
    }

    candidates: list[SecurityAlert] = []

    forecasts = (
        db.query(IntrusionForecast)
        .order_by(IntrusionForecast.intrusion_probability.desc())
        .limit(12)
        .all()
    )
    for fc in forecasts:
        key = (fc.source_ip, fc.target_ip, fc.target_port or 0, "Intrusion Forecast")
        if key in existing_keys:
            continue
        existing_keys.add(key)

        score = int(min(max(round(fc.intrusion_probability), 15), 99))
        sev = (
            "Critical"
            if fc.severity_tier == "CRITICAL_INTRUSION"
            else ("High" if fc.severity_tier == "ELEVATED_PROBE" else "Medium")
        )
        candidates.append(
            SecurityAlert(
                title=f"Predicted {fc.attack_vector} ({fc.predicted_window})",
                source_ip=fc.source_ip,
                target_ip=fc.target_ip,
                protocol=fc.protocol or "TCP",
                port=fc.target_port or 0,
                category="Intrusion Forecast",
                severity=sev,
                priority_score=score,
                priority_tier=_score_to_tier(score),
                alert_status="ACTIVE",
                incident_id=f"INC-{1000 + fc.id}" if score >= 75 else None,
                assigned_owner="SOC Tier-2" if score >= 75 else "SOC Tier-1",
                playbook_note=fc.recommended_action,
                notification_channel="SOC Console + Slack Webhook",
                notification_sent=1,
                created_at=fc.predicted_at or datetime.utcnow(),
            )
        )

    anomalies = (
        db.query(AnomalyRecord)
        .order_by(AnomalyRecord.risk_score.desc())
        .limit(12)
        .all()
    )
    for an in anomalies:
        key = (an.source_ip, an.destination_ip, an.destination_port or 0, "Anomaly Detection")
        if key in existing_keys:
            continue
        existing_keys.add(key)

        score = int(min(max(an.risk_score, 10), 99))
        sev = (
            "Critical"
            if an.classification == "DANGEROUS"
            else ("High" if an.classification == "RISK_ASSESSED" else "Low")
        )
        candidates.append(
            SecurityAlert(
                title=f"{an.behavioral_profile} — {an.detection_trigger}",
                source_ip=an.source_ip,
                target_ip=an.destination_ip,
                protocol=an.protocol or "TCP",
                port=an.destination_port or 0,
                category="Anomaly Detection",
                severity=sev,
                priority_score=score,
                priority_tier=_score_to_tier(score),
                alert_status="ACTIVE",
                incident_id=f"INC-{2000 + an.id}" if an.classification == "DANGEROUS" else None,
                assigned_owner="Incident Lead" if an.classification == "DANGEROUS" else "SOC Tier-1",
                playbook_note=an.rationale,
                notification_channel="SOC Console + Email Alert",
                notification_sent=1,
                created_at=an.detected_at or datetime.utcnow(),
            )
        )

    if not candidates and not existing_rows:
        flows = db.query(NetworkFlow).order_by(NetworkFlow.timestamp.desc()).limit(25).all()
        for f in flows:
            port = f.destination_port or 0
            plen = f.packet_length or 64
            is_new = f.source_ip not in BASELINE_KNOWN_IPS
            is_priv = port in RESTRICTED_CLEARANCE_PORTS and not f.source_ip.startswith("192.168.1.1")
            is_syn = bool(f.flag and "SYN" in f.flag.upper())
            flagged = f.status != "NORMAL" or is_new or is_priv or is_syn or plen > 3000

            if not flagged:
                continue

            key = (f.source_ip, f.destination_ip, port, "Flow Telemetry")
            if key in existing_keys:
                continue
            existing_keys.add(key)

            score = 25
            reasons = []
            if is_priv:
                score += 40
                reasons.append(f"Privileged Port {port}")
            if is_new:
                score += 22
                reasons.append("Unseen IP")
            if is_syn:
                score += 12
                reasons.append("SYN Flag")
            if f.status != "NORMAL":
                score += 15
                reasons.append(f"Status {f.status}")
            score = min(score, 99)

            sev = "Critical" if score >= 80 else ("High" if score >= 55 else "Medium")
            candidates.append(
                SecurityAlert(
                    title=f"{' + '.join(reasons) or 'Flow Anomaly'} on {f.protocol}:{port}",
                    source_ip=f.source_ip,
                    target_ip=f.destination_ip,
                    protocol=f.protocol or "TCP",
                    port=port,
                    category="Flow Telemetry",
                    severity=sev,
                    priority_score=score,
                    priority_tier=_score_to_tier(score),
                    alert_status="ACTIVE",
                    incident_id=f"INC-{3000 + f.id}" if score >= 80 else None,
                    assigned_owner="SOC Tier-2" if score >= 75 else "SOC Tier-1",
                    playbook_note="Inspect flow session, verify host clearance, and apply ACL rule if unauthorized.",
                    notification_channel="SOC Console + Webhook",
                    notification_sent=1,
                    created_at=f.timestamp or datetime.utcnow(),
                )
            )

    if not candidates and not existing_rows:
        candidates.append(
            SecurityAlert(
                title="Baseline Telemetry Alert — Perimeter Monitoring Active",
                source_ip="192.168.1.10",
                target_ip="104.21.44.12",
                protocol="TCP",
                port=443,
                category="Flow Telemetry",
                severity="Low",
                priority_score=25,
                priority_tier="P4",
                alert_status="ACTIVE",
                assigned_owner="SOC Tier-1",
                playbook_note="Continue passive flow inspection.",
                notification_channel="SOC Console",
                notification_sent=1,
            )
        )

    if candidates:
        try:
            db.add_all(candidates)
            db.commit()
        except Exception:
            db.rollback()
            raise


def _to_row(a: SecurityAlert) -> SecurityAlertRow:
    return SecurityAlertRow(
        id=a.id,
        title=a.title,
        source_ip=a.source_ip,
        target_ip=a.target_ip,
        protocol=a.protocol,
        port=a.port,
        category=a.category,
        severity=a.severity,
        priority_score=a.priority_score,
        priority_tier=a.priority_tier,
        alert_status=a.alert_status,
        incident_id=a.incident_id,
        assigned_owner=a.assigned_owner,
        playbook_note=a.playbook_note,
        notification_channel=a.notification_channel,
        notification_sent=bool(a.notification_sent),
        created_at=a.created_at or datetime.utcnow(),
    )


@router.get("/overview", response_model=AlertOverviewResponse)
def get_alert_overview(
    sync: bool = Query(False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if sync or db.query(SecurityAlert).count() == 0:
        _sync_alerts_from_telemetry(db)

    rows_db = (
        db.query(SecurityAlert)
        .order_by(SecurityAlert.priority_score.desc(), SecurityAlert.id.desc())
        .all()
    )
    alerts = [_to_row(r) for r in rows_db]
    prioritized_alerts = sorted(alerts, key=lambda x: x.priority_score, reverse=True)
    incidents = [
        a for a in alerts if a.incident_id or a.alert_status in {"CONTAINED", "RESOLVED"}
    ]

    notifications: list[AlertNotificationLog] = []
    for a in alerts[:12]:
        group = (
            "Incident Response Team"
            if a.priority_tier == "P1"
            else ("Security Leads" if a.priority_tier == "P2" else "SOC Analysts")
        )
        notifications.append(
            AlertNotificationLog(
                id=a.id,
                alert_id=a.id,
                title=a.title,
                severity=a.severity,
                priority_tier=a.priority_tier,
                channel=a.notification_channel,
                recipient_group=group,
                status="DISPATCHED" if a.notification_sent else "QUEUED",
                dispatched_at=a.created_at,
            )
        )

    return AlertOverviewResponse(
        alerts=alerts,
        prioritized_alerts=prioritized_alerts,
        incidents=incidents,
        notifications=notifications,
    )


@router.post("/{alert_id}/action", response_model=SecurityAlertRow)
def perform_alert_action(
    alert_id: int,
    body: AlertTriageAction,
    current_user: User = Depends(require_roles(["Administrator", "Team Lead", "Security Analyst"])),
    db: Session = Depends(get_db),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    act = body.action.upper()
    if act == "ACKNOWLEDGE":
        alert.alert_status = "ACKNOWLEDGED"
    elif act == "PRIORITIZE":
        new_score = int(
            min(max(body.priority_score if body.priority_score is not None else 85, 1), 100)
        )
        alert.priority_score = new_score
        alert.priority_tier = _score_to_tier(new_score)
    elif act == "CREATE_INCIDENT":
        alert.incident_id = alert.incident_id or f"INC-{3000 + alert.id}"
        alert.alert_status = "ACTIVE"
        alert.assigned_owner = body.assigned_owner or (current_user.name or current_user.email)
    elif act == "CONTAIN":
        alert.incident_id = alert.incident_id or f"INC-{3000 + alert.id}"
        alert.alert_status = "CONTAINED"
    elif act == "RESOLVE":
        alert.alert_status = "RESOLVED"
    elif act == "NOTIFY":
        if body.channel:
            alert.notification_channel = body.channel
        alert.notification_sent = 1
    else:
        raise HTTPException(status_code=400, detail="Unsupported alert action")

    if body.assigned_owner:
        alert.assigned_owner = body.assigned_owner
    if body.playbook_note:
        alert.playbook_note = body.playbook_note

    try:
        db.commit()
        db.refresh(alert)
    except Exception:
        db.rollback()
        raise

    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action=f"ALERT_{act}",
        target_type="SECURITY_ALERT",
        status="SUCCESS",
        details={"alert_id": alert.id, "action": act, "tier": alert.priority_tier},
    )
    return _to_row(alert)