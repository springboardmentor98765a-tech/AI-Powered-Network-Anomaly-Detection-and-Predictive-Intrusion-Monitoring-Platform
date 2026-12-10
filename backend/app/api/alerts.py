import smtplib
from email.message import EmailMessage
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user, log_audit, require_roles
from app.api.prediction import ensure_initial_predictions
from app.core.config import settings
from app.core.security import (
    decrypt_contact_value,
    encrypt_contact_value,
    mask_email,
    mask_phone,
)
from app.db.session import get_db
from app.models.alert import (
    IncidentNote,
    NotificationDispatch,
    SecurityIncident,
    ThreatAlert,
    UserNotificationPreference,
)
from app.models.audit import AuditAction, AuditStatus
from app.models.prediction import PredictedThreat
from app.models.user import User, UserRole
from app.schemas.alert import (
    AlertsOverviewResponse,
    IncidentNoteCreateRequest,
    IncidentNoteResponse,
    IncidentStatusUpdateRequest,
    NotificationDispatchResponse,
    NotificationPreferenceResponse,
    NotificationPreferenceUpdateRequest,
    SecurityIncidentResponse,
    ThreatAlertCreateRequest,
    ThreatAlertResponse,
)

router = APIRouter(prefix="/alerts", tags=["Alert Management"])

PRIORITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
RISK_SOURCE_NOTE = "Prioritized using the Risk Score calculated in Intrusion Prediction"


def classify_alert_priority(risk_score_100: float) -> tuple[str, str]:
    if risk_score_100 >= 80.0:
        return "CRITICAL", "Critical Priority Alert"
    if risk_score_100 >= 60.0:
        return "HIGH", "High Priority Alert"
    if risk_score_100 >= 30.0:
        return "MEDIUM", "Medium Priority Alert"
    return "LOW", "Low Priority Alert"


def _extract_dst_ip(target_asset: str) -> str:
    token = target_asset.split()[0].strip()
    if "/" in token:
        return token.split("/")[0]
    if ":" in token:
        return token.split(":")[0]
    return token or "10.0.0.5"


def _send_optional_smtp(to_email: str, subject: str, body: str) -> str:
    """
    Sends email via configured SMTP settings (Gmail TLS or local SMTP server).
    Returns accurate delivery status: SENT_SMTP, SMTP_FAILED, or LOGGED_LOCAL.
    """
    smtp_host = (settings.SMTP_HOST or "").strip()
    if not smtp_host:
        return "LOGGED_LOCAL"
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.SMTP_FROM or settings.SMTP_USER or "alerts@netshield.ai"
        msg["To"] = to_email
        msg.set_content(body)
        with smtplib.SMTP(smtp_host, settings.SMTP_PORT, timeout=5) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USER and settings.SMTP_PASSWORD:
                server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.send_message(msg)
        return "SENT_SMTP"
    except Exception:
        return "SMTP_FAILED"


def _ensure_user_preference(db: Session, user: User) -> UserNotificationPreference:
    pref = db.query(UserNotificationPreference).filter(UserNotificationPreference.user_id == user.id).first()
    if pref:
        return pref

    default_mobiles = {
        "admin": "+1-555-0101",
        "lead_sarah": "+1-555-0142",
        "analyst_alex": "+1-555-0178",
        "analyst_priya": "+1-555-0189",
    }
    mobile_plain = default_mobiles.get(user.username)
    pref = UserNotificationPreference(
        user_id=user.id,
        encrypted_email=encrypt_contact_value(user.email),
        encrypted_mobile=encrypt_contact_value(mobile_plain) if mobile_plain else None,
        masked_email=mask_email(user.email),
        masked_mobile=mask_phone(mobile_plain) if mobile_plain else None,
        preferred_channel="BOTH" if mobile_plain else "EMAIL",
        push_enabled=True,
        min_priority_for_push="MEDIUM",
    )
    db.add(pref)
    db.commit()
    db.refresh(pref)
    return pref


def dispatch_notifications_for_alert(
    db: Session,
    alert: ThreatAlert,
    target_user: User | None = None,
) -> list[NotificationDispatch]:
    """
    Sends push notifications (Email, Mobile Push, or Both) for an alert
    using encrypted user contact records and saved channel preferences.
    """
    if target_user:
        users = [target_user]
    else:
        users = db.query(User).filter(User.is_active == True).all()

    alert_rank = PRIORITY_RANK.get(alert.priority_tier, 2)
    created_dispatches: list[NotificationDispatch] = []

    for u in users:
        pref = _ensure_user_preference(db, u)
        if not pref.push_enabled or pref.preferred_channel == "NONE":
            continue
        min_rank = PRIORITY_RANK.get(pref.min_priority_for_push, 2)
        if alert_rank < min_rank:
            continue

        summary = (
            f"[{alert.priority_label}] {alert.title} | Risk {alert.risk_score_100}/100 | "
            f"{alert.source_ip} -> {alert.destination_ip}"
            f"{f':{alert.target_port}' if alert.target_port else ''}"
        )

        if pref.preferred_channel in ("EMAIL", "BOTH") and pref.encrypted_email:
            plain_email = decrypt_contact_value(pref.encrypted_email)
            email_status = "LOGGED_LOCAL"
            if plain_email:
                email_status = _send_optional_smtp(
                    plain_email,
                    f"NetShield AI {alert.priority_label}: {alert.title}",
                    f"{summary}\n\nReason: {alert.reason_generated}\nTarget: {alert.intended_target}",
                )
            d_email = NotificationDispatch(
                alert_id=alert.id,
                user_id=u.id,
                recipient_username=u.username,
                channel="EMAIL",
                recipient_masked=pref.masked_email or mask_email(u.email) or "***",
                priority_tier=alert.priority_tier,
                risk_score_100=alert.risk_score_100,
                message_summary=summary,
                delivery_status=email_status,
            )
            db.add(d_email)
            created_dispatches.append(d_email)

        if pref.preferred_channel in ("MOBILE", "BOTH") and pref.encrypted_mobile:
            d_mobile = NotificationDispatch(
                alert_id=alert.id,
                user_id=u.id,
                recipient_username=u.username,
                channel="MOBILE_PUSH",
                recipient_masked=pref.masked_mobile or "***",
                priority_tier=alert.priority_tier,
                risk_score_100=alert.risk_score_100,
                message_summary=summary,
                delivery_status="PUSH_DISPATCHED",
            )
            db.add(d_mobile)
            created_dispatches.append(d_mobile)

    if created_dispatches:
        alert.notification_dispatched = True
    db.commit()
    for d in created_dispatches:
        db.refresh(d)
    return created_dispatches


def _next_code(db: Session, model_cls, col_name: str, prefix: str) -> str:
    count = db.query(model_cls).count() + 1
    while True:
        code = f"{prefix}-{count:03d}"
        exists = db.query(model_cls).filter(getattr(model_cls, col_name) == code).first()
        if not exists:
            return code
        count += 1


def _create_alert_and_incident(
    db: Session,
    title: str,
    attack_category: str,
    source_ip: str,
    destination_ip: str,
    target_port: int | None,
    intended_target: str,
    reason_generated: str,
    risk_score_100: float,
    action_taken: str,
    predicted_threat_id: int | None = None,
    initial_incident_status: str = "OPEN",
    assigned_user: User | None = None,
    initial_note: str | None = None,
) -> tuple[ThreatAlert, SecurityIncident]:
    priority_tier, priority_label = classify_alert_priority(risk_score_100)
    alert_status = (
        "RESOLVED"
        if initial_incident_status == "COMPLETED"
        else "ACKNOWLEDGED"
        if initial_incident_status == "IN_PROGRESS"
        else "ACTIVE"
    )

    alert = ThreatAlert(
        alert_code=_next_code(db, ThreatAlert, "alert_code", "ALT-2026"),
        predicted_threat_id=predicted_threat_id,
        title=title,
        attack_category=attack_category,
        source_ip=source_ip,
        destination_ip=destination_ip,
        target_port=target_port,
        intended_target=intended_target,
        reason_generated=reason_generated,
        risk_score_100=round(risk_score_100, 1),
        risk_score_10=round(risk_score_100 / 10.0, 1),
        priority_tier=priority_tier,
        priority_label=priority_label,
        risk_source_note=RISK_SOURCE_NOTE,
        status=alert_status,
        action_taken=action_taken,
        notification_dispatched=False,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    incident = SecurityIncident(
        incident_code=_next_code(db, SecurityIncident, "incident_code", "INC-2026"),
        alert_id=alert.id,
        title=title,
        reason_generated=reason_generated,
        source_ip=source_ip,
        destination_ip=destination_ip,
        target_port=target_port,
        intended_target=intended_target,
        risk_score_100=round(risk_score_100, 1),
        priority_tier=priority_tier,
        status=initial_incident_status,
        assigned_to_id=assigned_user.id if assigned_user else None,
        assigned_to_name=(assigned_user.full_name or assigned_user.username) if assigned_user else None,
        completed_at=datetime.now(timezone.utc) if initial_incident_status == "COMPLETED" else None,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    if initial_note and assigned_user:
        note = IncidentNote(
            incident_id=incident.id,
            author_id=assigned_user.id,
            author_username=assigned_user.username,
            author_name=assigned_user.full_name or assigned_user.username,
            note_text=initial_note,
        )
        db.add(note)
        db.commit()

    dispatch_notifications_for_alert(db, alert)
    return alert, incident


def ensure_initial_alerts(db: Session):
    """Seeds encrypted user notification preferences, threat alerts, incidents, and dispatches."""
    ensure_initial_predictions(db)

    users = db.query(User).all()
    for u in users:
        _ensure_user_preference(db, u)

    if db.query(ThreatAlert).count() > 0:
        return

    lead = db.query(User).filter(User.role == UserRole.TEAM_LEAD).first()
    admin = db.query(User).filter(User.role == UserRole.ADMIN).first()
    handler = lead or admin

    threats = db.query(PredictedThreat).order_by(desc(PredictedThreat.risk_score_100)).all()
    status_cycle = ["OPEN", "IN_PROGRESS", "IN_PROGRESS", "COMPLETED", "OPEN"]
    action_cycle = ["Blocked", "Rate Limited", "Blocked", "Logged", "Logged"]
    notes_map = {
        1: "Verified SYN rate spike on edge firewall; upstream rate-limit policy enabled pending permanent ACL update.",
        2: "Confirmed 403 endpoint probing from internal host; session audit initiated and token rotation scheduled.",
        3: "Port scan probes dropped at perimeter ACL; confirmed no internal ports were compromised.",
    }

    for idx, t in enumerate(threats):
        inc_status = status_cycle[idx % len(status_cycle)]
        act = action_cycle[idx % len(action_cycle)]
        dst_ip = _extract_dst_ip(t.target_asset)
        _create_alert_and_incident(
            db=db,
            title=t.threat_name,
            attack_category=t.attack_category,
            source_ip=t.source_ip,
            destination_ip=dst_ip,
            target_port=t.target_port,
            intended_target=t.target_asset,
            reason_generated=f"{t.notice_statement} Indicators: {t.trigger_indicators}",
            risk_score_100=t.risk_score_100,
            action_taken=act,
            predicted_threat_id=t.id,
            initial_incident_status=inc_status,
            assigned_user=handler if inc_status != "OPEN" else None,
            initial_note=notes_map.get(idx) if inc_status != "OPEN" else None,
        )


def sync_unalerted_predictions(db: Session) -> list[ThreatAlert]:
    """Automatically converts any unalerted PredictedThreat rows into prioritized alerts, incidents, and notifications."""
    ensure_initial_alerts(db)
    existing_threat_ids = {
        row[0]
        for row in db.query(ThreatAlert.predicted_threat_id)
        .filter(ThreatAlert.predicted_threat_id.isnot(None))
        .all()
    }
    unalerted = (
        db.query(PredictedThreat)
        .filter(PredictedThreat.status != "MITIGATED")
        .all()
    )

    created_alerts: list[ThreatAlert] = []
    for t in unalerted:
        if t.id in existing_threat_ids:
            continue
        dst_ip = _extract_dst_ip(t.target_asset)[:45]
        alert, _ = _create_alert_and_incident(
            db=db,
            title=t.threat_name[:160],
            attack_category=t.attack_category[:50],
            source_ip=t.source_ip[:45],
            destination_ip=dst_ip,
            target_port=t.target_port,
            intended_target=t.target_asset[:150],
            reason_generated=f"{t.notice_statement} Indicators: {t.trigger_indicators}",
            risk_score_100=t.risk_score_100,
            action_taken="Blocked" if t.risk_score_100 >= 80 else "Logged",
            predicted_threat_id=t.id,
        )
        created_alerts.append(alert)
    return created_alerts


def _serialize_alert(a: ThreatAlert) -> ThreatAlertResponse:
    return ThreatAlertResponse(
        id=a.id,
        alert_code=a.alert_code,
        predicted_threat_id=a.predicted_threat_id,
        title=a.title,
        attack_category=a.attack_category,
        source_ip=a.source_ip,
        destination_ip=a.destination_ip,
        target_port=a.target_port,
        intended_target=a.intended_target,
        reason_generated=a.reason_generated,
        risk_score_100=a.risk_score_100,
        risk_score_10=a.risk_score_10,
        priority_tier=a.priority_tier,
        priority_label=a.priority_label,
        risk_source_note=a.risk_source_note,
        status=a.status,
        action_taken=a.action_taken,
        notification_dispatched=a.notification_dispatched,
        incident_id=a.incident.id if a.incident else None,
        incident_code=a.incident.incident_code if a.incident else None,
        incident_status=a.incident.status if a.incident else None,
        created_at=a.created_at,
    )


def _serialize_incident(inc: SecurityIncident) -> SecurityIncidentResponse:
    return SecurityIncidentResponse(
        id=inc.id,
        incident_code=inc.incident_code,
        alert_id=inc.alert_id,
        alert_code=inc.alert.alert_code if inc.alert else None,
        title=inc.title,
        reason_generated=inc.reason_generated,
        source_ip=inc.source_ip,
        destination_ip=inc.destination_ip,
        target_port=inc.target_port,
        intended_target=inc.intended_target,
        risk_score_100=inc.risk_score_100,
        priority_tier=inc.priority_tier,
        status=inc.status,
        assigned_to_id=inc.assigned_to_id,
        assigned_to_name=inc.assigned_to_name,
        notes=[IncidentNoteResponse.model_validate(n) for n in inc.notes],
        created_at=inc.created_at,
        updated_at=inc.updated_at,
        completed_at=inc.completed_at,
    )


@router.get("/overview", response_model=AlertsOverviewResponse)
def get_alerts_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sync_unalerted_predictions(db)
    alerts = db.query(ThreatAlert).all()
    incidents = db.query(SecurityIncident).all()
    dispatches_count = db.query(NotificationDispatch).count()

    return AlertsOverviewResponse(
        total_alerts=len(alerts),
        critical_priority_count=sum(1 for a in alerts if a.priority_tier == "CRITICAL"),
        high_priority_count=sum(1 for a in alerts if a.priority_tier == "HIGH"),
        medium_priority_count=sum(1 for a in alerts if a.priority_tier == "MEDIUM"),
        low_priority_count=sum(1 for a in alerts if a.priority_tier == "LOW"),
        open_incidents_count=sum(1 for i in incidents if i.status == "OPEN"),
        in_progress_incidents_count=sum(1 for i in incidents if i.status == "IN_PROGRESS"),
        completed_incidents_count=sum(1 for i in incidents if i.status == "COMPLETED"),
        notifications_sent_count=dispatches_count,
    )


@router.get("", response_model=list[ThreatAlertResponse])
def list_threat_alerts(
    priority_tier: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    attack_category: str | None = Query(None),
    action_taken: str | None = Query(None),
    search: str | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns prioritized threat alerts sorted by Intrusion Prediction risk score."""
    sync_unalerted_predictions(db)
    query = db.query(ThreatAlert)

    if priority_tier and priority_tier != "ALL":
        query = query.filter(ThreatAlert.priority_tier == priority_tier.upper())
    if status_filter and status_filter != "ALL":
        query = query.filter(ThreatAlert.status == status_filter.upper())
    if attack_category and attack_category != "ALL":
        query = query.filter(ThreatAlert.attack_category.ilike(f"%{attack_category.strip()}%"))
    if action_taken and action_taken != "ALL":
        query = query.filter(ThreatAlert.action_taken.ilike(action_taken.strip()))
    if search:
        s = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ThreatAlert.alert_code.ilike(s),
                ThreatAlert.title.ilike(s),
                ThreatAlert.source_ip.ilike(s),
                ThreatAlert.destination_ip.ilike(s),
                ThreatAlert.attack_category.ilike(s),
                ThreatAlert.intended_target.ilike(s),
            )
        )

    alerts = query.order_by(desc(ThreatAlert.risk_score_100), desc(ThreatAlert.created_at)).all()
    return [_serialize_alert(a) for a in alerts]


@router.post("", response_model=ThreatAlertResponse, status_code=status.HTTP_201_CREATED)
def create_threat_alert(
    payload: ThreatAlertCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Creates a real-time threat alert, prioritizes it from risk_score_100,
    opens a linked security incident, and dispatches push notifications.
    """
    ensure_initial_alerts(db)
    alert, incident = _create_alert_and_incident(
        db=db,
        title=payload.title,
        attack_category=payload.attack_category,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        target_port=payload.target_port,
        intended_target=payload.intended_target,
        reason_generated=payload.reason_generated,
        risk_score_100=payload.risk_score_100,
        action_taken=payload.action_taken,
    )

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="THREAT_ALERT",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=alert.alert_code,
        details={
            "priority_tier": alert.priority_tier,
            "risk_score_100": alert.risk_score_100,
            "incident_code": incident.incident_code,
            "notification_dispatched": alert.notification_dispatched,
        },
        ip_address=get_client_ip(request),
    )
    return _serialize_alert(alert)


@router.post("/generate-from-predictions")
def generate_alerts_from_predictions(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Reconciles any PredictedThreat records without existing alerts, creates prioritized
    alerts and OPEN incidents, and dispatches push notifications to registered users.
    """
    created_alerts = [_serialize_alert(a) for a in sync_unalerted_predictions(db)]

    if created_alerts:
        log_audit(
            db=db,
            action=AuditAction.SECURITY_ALERT,
            target_type="THREAT_ALERT",
            status=AuditStatus.SUCCESS,
            actor_id=current_user.id,
            actor_username=current_user.username,
            target_id="BATCH_PREDICTION_SYNC",
            details={"generated_count": len(created_alerts)},
            ip_address=get_client_ip(request),
        )

    return {
        "generated_count": len(created_alerts),
        "alerts": created_alerts,
    }


@router.post("/{alert_id}/notify", response_model=list[NotificationDispatchResponse])
def trigger_alert_notification(
    alert_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Dispatches push notifications for an existing alert to the current user's registered channel."""
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat alert not found.")

    pref = _ensure_user_preference(db, current_user)
    if not pref.push_enabled or pref.preferred_channel == "NONE":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Push notifications are currently disabled in your preferences.",
        )

    # Temporarily evaluate delivery regardless of min_priority_for_push when explicitly triggered
    original_min = pref.min_priority_for_push
    pref.min_priority_for_push = "LOW"
    dispatches = dispatch_notifications_for_alert(db, alert, target_user=current_user)
    pref.min_priority_for_push = original_min
    db.commit()

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="SECURITY_NOTIFICATION",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=alert.alert_code,
        details={"channels": [d.channel for d in dispatches], "manual_trigger": True},
        ip_address=get_client_ip(request),
    )

    return [
        NotificationDispatchResponse(
            id=d.id,
            alert_id=d.alert_id,
            alert_code=alert.alert_code,
            recipient_username=d.recipient_username,
            channel=d.channel,
            recipient_masked=d.recipient_masked,
            priority_tier=d.priority_tier,
            risk_score_100=d.risk_score_100,
            message_summary=d.message_summary,
            delivery_status=d.delivery_status,
            sent_at=d.sent_at,
        )
        for d in dispatches
    ]


@router.get("/preferences", response_model=NotificationPreferenceResponse)
def get_notification_preferences(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns the current user's masked notification preferences (contact values stored encrypted)."""
    pref = _ensure_user_preference(db, current_user)
    return NotificationPreferenceResponse(
        user_id=current_user.id,
        username=current_user.username,
        masked_email=pref.masked_email,
        masked_mobile=pref.masked_mobile,
        has_email=bool(pref.encrypted_email),
        has_mobile=bool(pref.encrypted_mobile),
        preferred_channel=pref.preferred_channel,
        push_enabled=pref.push_enabled,
        min_priority_for_push=pref.min_priority_for_push,
        updated_at=pref.updated_at,
    )


@router.put("/preferences", response_model=NotificationPreferenceResponse)
def update_notification_preferences(
    payload: NotificationPreferenceUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Updates notification contact details (encrypted at rest) and channel selection (Email, Mobile, Both)."""
    pref = _ensure_user_preference(db, current_user)

    if payload.email is not None:
        clean_email = str(payload.email).strip().lower()
        pref.encrypted_email = encrypt_contact_value(clean_email)
        pref.masked_email = mask_email(clean_email)

    if payload.mobile_number is not None:
        clean_mobile = payload.mobile_number.strip()
        pref.encrypted_mobile = encrypt_contact_value(clean_mobile)
        pref.masked_mobile = mask_phone(clean_mobile)

    if payload.preferred_channel in ("MOBILE", "BOTH") and not pref.encrypted_mobile:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a mobile phone number to enable mobile push notifications.",
        )

    if payload.preferred_channel in ("EMAIL", "BOTH") and not pref.encrypted_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide an email address to enable email notifications.",
        )

    pref.preferred_channel = payload.preferred_channel
    pref.push_enabled = payload.push_enabled
    pref.min_priority_for_push = payload.min_priority_for_push
    db.commit()
    db.refresh(pref)

    log_audit(
        db=db,
        action=AuditAction.USER_UPDATE,
        target_type="NOTIFICATION_PREFERENCE",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=str(current_user.id),
        details={
            "preferred_channel": pref.preferred_channel,
            "push_enabled": pref.push_enabled,
            "min_priority_for_push": pref.min_priority_for_push,
        },
        ip_address=get_client_ip(request),
    )

    return NotificationPreferenceResponse(
        user_id=current_user.id,
        username=current_user.username,
        masked_email=pref.masked_email,
        masked_mobile=pref.masked_mobile,
        has_email=bool(pref.encrypted_email),
        has_mobile=bool(pref.encrypted_mobile),
        preferred_channel=pref.preferred_channel,
        push_enabled=pref.push_enabled,
        min_priority_for_push=pref.min_priority_for_push,
        updated_at=pref.updated_at,
    )


@router.get("/notifications", response_model=list[NotificationDispatchResponse])
def list_notification_dispatches(
    channel: str | None = Query(None),
    priority_tier: str | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns dispatched email and mobile push notifications."""
    sync_unalerted_predictions(db)
    query = db.query(NotificationDispatch)

    if current_user.role not in (UserRole.ADMIN, UserRole.TEAM_LEAD):
        query = query.filter(NotificationDispatch.user_id == current_user.id)

    if channel and channel != "ALL":
        query = query.filter(NotificationDispatch.channel == channel.upper())
    if priority_tier and priority_tier != "ALL":
        query = query.filter(NotificationDispatch.priority_tier == priority_tier.upper())

    dispatches = query.order_by(desc(NotificationDispatch.sent_at)).limit(100).all()
    return [
        NotificationDispatchResponse(
            id=d.id,
            alert_id=d.alert_id,
            alert_code=d.alert.alert_code if d.alert else None,
            recipient_username=d.recipient_username,
            channel=d.channel,
            recipient_masked=d.recipient_masked,
            priority_tier=d.priority_tier,
            risk_score_100=d.risk_score_100,
            message_summary=d.message_summary,
            delivery_status=d.delivery_status,
            sent_at=d.sent_at,
        )
        for d in dispatches
    ]


@router.get("/incidents", response_model=list[SecurityIncidentResponse])
def list_security_incidents(
    status_filter: str | None = Query(None, alias="status"),
    priority_tier: str | None = Query(None),
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.TEAM_LEAD])),
    db: Session = Depends(get_db),
):
    """
    Incident Management list. Strictly restricted to Administrators and Team Leads.
    Security Analysts receive 403 Forbidden.
    """
    sync_unalerted_predictions(db)
    query = db.query(SecurityIncident)
    if status_filter and status_filter != "ALL":
        query = query.filter(SecurityIncident.status == status_filter.upper())
    if priority_tier and priority_tier != "ALL":
        query = query.filter(SecurityIncident.priority_tier == priority_tier.upper())

    incidents = query.order_by(desc(SecurityIncident.risk_score_100), desc(SecurityIncident.created_at)).all()
    return [_serialize_incident(inc) for inc in incidents]


@router.patch("/incidents/{incident_id}/status", response_model=SecurityIncidentResponse)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.TEAM_LEAD])),
    db: Session = Depends(get_db),
):
    """
    Updates incident lifecycle status (OPEN -> IN_PROGRESS -> COMPLETED).
    Restricted to Administrators and Team Leads.
    """
    incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security incident not found.")

    incident.status = payload.status
    incident.assigned_to_id = current_user.id
    incident.assigned_to_name = current_user.full_name or current_user.username
    incident.updated_at = datetime.now(timezone.utc)
    if payload.status == "COMPLETED":
        incident.completed_at = datetime.now(timezone.utc)
    else:
        incident.completed_at = None

    if incident.alert:
        incident.alert.status = (
            "RESOLVED"
            if payload.status == "COMPLETED"
            else "ACKNOWLEDGED"
            if payload.status == "IN_PROGRESS"
            else "ACTIVE"
        )

    db.commit()
    db.refresh(incident)

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="SECURITY_INCIDENT",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=incident.incident_code,
        details={"new_status": incident.status, "source_ip": incident.source_ip},
        ip_address=get_client_ip(request),
    )

    return _serialize_incident(incident)


@router.post("/incidents/{incident_id}/notes", response_model=SecurityIncidentResponse, status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreateRequest,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.TEAM_LEAD])),
    db: Session = Depends(get_db),
):
    """
    Appends investigation findings to an incident.
    Restricted to Administrators and Team Leads.
    """
    incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security incident not found.")

    note = IncidentNote(
        incident_id=incident.id,
        author_id=current_user.id,
        author_username=current_user.username,
        author_name=current_user.full_name or current_user.username,
        note_text=payload.note_text.strip(),
    )
    db.add(note)
    incident.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(incident)

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="SECURITY_INCIDENT",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=incident.incident_code,
        details={"action": "NOTE_ADDED", "note_length": len(payload.note_text.strip())},
        ip_address=get_client_ip(request),
    )

    return _serialize_incident(incident)
