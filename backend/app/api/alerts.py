from datetime import datetime, timezone
import hashlib
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import AlertIncidentNote, AlertNotification, AuditLog, SecurityAlert, User, utc_now
from app.services.alert_management import _send_email, provider_status

router = APIRouter(prefix="/alerts", tags=["Alert Management"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")
MANAGER_ROLES = ("Administrator", "Team Lead / Supervisor")


class PreferencesUpdate(BaseModel):
    alert_channel: Literal["EMAIL", "SMS"]
    alerts_enabled: bool = True
    phone_number: str | None = Field(default=None, max_length=20)

    @field_validator("phone_number")
    @classmethod
    def validate_phone(cls, value):
        if value is None or not value.strip():
            return None
        if not re.fullmatch(r"\+[1-9]\d{7,14}", value.strip()):
            raise ValueError("Use international E.164 format, for example +14155552671.")
        return value.strip()


class StatusUpdate(BaseModel):
    status: Literal["OPEN", "IN_PROGRESS", "COMPLETED"]


class NoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


def _alert_data(alert: SecurityAlert, db: Session, include_history: bool = False) -> dict:
    notes = db.execute(select(AlertIncidentNote, User.name).outerjoin(User, User.id == AlertIncidentNote.author_id).where(AlertIncidentNote.alert_id == alert.id).order_by(AlertIncidentNote.created_at.desc())).all()
    delivery = db.execute(select(AlertNotification.status, AlertNotification.channel, func.count(AlertNotification.id)).where(AlertNotification.alert_id == alert.id).group_by(AlertNotification.status, AlertNotification.channel)).all()
    result = {
        "id": alert.id, "title": alert.title, "reason": alert.reason,
        "risk_score": alert.risk_score, "priority": alert.priority,
        "source_ip": alert.source_ip, "destination_ip": alert.destination_ip,
        "source_port": alert.source_port, "destination_port": alert.destination_port,
        "protocol": alert.protocol, "packet_count": alert.packet_count,
        "total_bytes": alert.total_bytes, "evidence": alert.evidence,
        "status": alert.status, "occurrence_count": alert.occurrence_count,
        "first_seen": alert.first_seen, "last_seen": alert.last_seen,
        "updated_at": alert.updated_at,
        "delivery": [{"status": row[0], "channel": row[1], "count": row[2]} for row in delivery],
    }
    if include_history:
        result["notes"] = [{"id": note.id, "note": note.note, "author": author or "Former user", "created_at": note.created_at} for note, author in notes]
    return result


@router.get("/preferences")
def get_preferences(actor: User = Depends(get_current_user)):
    return {"email": actor.email, "phone_number": actor.phone_number, "alert_channel": actor.alert_channel, "alerts_enabled": actor.alerts_enabled, "providers": provider_status()}


@router.put("/preferences")
def update_preferences(payload: PreferencesUpdate, db: Session = Depends(get_db), actor: User = Depends(get_current_user)):
    has_phone_update = "phone_number" in payload.model_fields_set
    selected_phone = payload.phone_number if has_phone_update else actor.phone_number
    if payload.alert_channel == "SMS" and not selected_phone:
        raise HTTPException(status_code=422, detail="Add a phone number before selecting SMS.")
    if has_phone_update:
        actor.phone_number = payload.phone_number
    actor.alert_channel = payload.alert_channel
    actor.alerts_enabled = payload.alerts_enabled
    db.add(AuditLog(actor_user_id=actor.id, action="ALERT_PREFERENCES_UPDATED", target_type="User", target_id=str(actor.id), status="SUCCESS", details={"channel": actor.alert_channel, "alerts_enabled": actor.alerts_enabled, "phone_configured": bool(actor.phone_number)}))
    db.commit()
    return get_preferences(actor)


@router.get("/summary")
def alert_summary(db: Session = Depends(get_db), actor: User = Depends(require_roles(*VIEW_ROLES))):
    counts = {status: db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.status == status)) or 0 for status in ("OPEN", "IN_PROGRESS", "COMPLETED")}
    priorities = {priority: db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.status != "COMPLETED", SecurityAlert.priority == priority)) or 0 for priority in ("LOW", "MEDIUM", "HIGH")}
    return {"total": sum(counts.values()), "open": counts["OPEN"], "in_progress": counts["IN_PROGRESS"], "completed": counts["COMPLETED"], "active_by_priority": priorities, "providers": provider_status()}


@router.post("/demo-email")
def send_demo_email(db: Session = Depends(get_db), actor: User = Depends(require_roles("Administrator"))):
    """Send one clearly labelled high-priority demo email to the signed-in admin."""
    if not actor.alerts_enabled:
        raise HTTPException(status_code=409, detail="Enable email notifications in Security Notifications first.")
    fingerprint = hashlib.sha256(f"netshield-module5-demo:{actor.id}".encode()).hexdigest()
    alert = db.scalar(select(SecurityAlert).where(SecurityAlert.fingerprint == fingerprint))
    if alert is None:
        now = utc_now()
        alert = SecurityAlert(
            fingerprint=fingerprint,
            title="[DEMO] High-priority predicted threat",
            reason="DEMO ONLY: synthetic incident created to demonstrate alert prioritization and email delivery. This is not a detected network event.",
            risk_score=97,
            priority="HIGH",
            source_ip="203.0.113.25",
            destination_ip="198.51.100.40",
            source_port=49152,
            destination_port=22,
            protocol="TCP",
            packet_count=24,
            total_bytes=18400,
            evidence={"demo": True, "attack_probability": 97.0, "repeat_probability": None},
            status="OPEN",
            first_seen=now,
            last_seen=now,
        )
        db.add(alert)
        db.flush()
    event = db.scalar(select(AlertNotification).where(
        AlertNotification.alert_id == alert.id,
        AlertNotification.user_id == actor.id,
        AlertNotification.generation == alert.notification_generation,
    ))
    if event and event.status == "SENT":
        return {"status": "ALREADY_SENT", "alert_id": alert.id, "message": "The one-time demo email was already sent to your account."}
    if event and event.status == "SENDING":
        return {"status": "SENDING", "alert_id": alert.id, "message": "The one-time demo email is already being processed."}
    if event is None:
        event = AlertNotification(
            alert_id=alert.id, user_id=actor.id,
            generation=alert.notification_generation,
            channel="EMAIL", status="SENDING", attempt_count=1,
            next_attempt_at=utc_now(),
        )
        db.add(event)
    else:
        event.status = "SENDING"
        event.attempt_count += 1
        event.last_error = None
    db.add(AuditLog(actor_user_id=actor.id, action="ALERT_DEMO_EMAIL_REQUESTED", target_type="SecurityAlert", target_id=str(alert.id), status="SUCCESS", details={"demo_only": True}))
    db.commit()
    try:
        body = (
            "DEMO ONLY — this synthetic alert was created for your Module 5 presentation. "
            "It was not generated from captured traffic and does not indicate a real attack.\n\n"
            f"Priority: HIGH\nRisk score: {alert.risk_score}/100\n"
            f"Source: {alert.source_ip}:{alert.source_port}\n"
            f"Destination: {alert.destination_ip}:{alert.destination_port}\n"
            f"Reason: {alert.reason}\n\nOpen Alert Management and select Incident Management to review it."
        )
        _send_email(actor.email, alert.title, body)
    except Exception:
        event.status = "FAILED"
        event.last_error = "Demo email could not be sent; check SMTP settings and backend logs."
        db.commit()
        raise HTTPException(status_code=502, detail="Demo alert was saved, but email delivery failed. Check SMTP settings and try again.")
    event.status = "SENT"
    event.sent_at = utc_now()
    event.last_error = None
    db.commit()
    return {"status": "SENT", "alert_id": alert.id, "recipient": actor.email, "message": "One demo email was sent to your account."}


@router.get("")
def list_alerts(status: Literal["OPEN", "IN_PROGRESS", "COMPLETED"] | None = None, priority: Literal["LOW", "MEDIUM", "HIGH"] | None = None, limit: int = Query(default=100, ge=1, le=250), offset: int = Query(default=0, ge=0), db: Session = Depends(get_db), actor: User = Depends(require_roles(*VIEW_ROLES))):
    query = select(SecurityAlert)
    if status:
        query = query.where(SecurityAlert.status == status)
    if priority:
        query = query.where(SecurityAlert.priority == priority)
    query = query.order_by(SecurityAlert.risk_score.desc(), SecurityAlert.last_seen.desc())
    return [_alert_data(alert, db) for alert in db.scalars(query.offset(offset).limit(limit)).all()]


@router.get("/{alert_id}")
def get_alert(alert_id: int, db: Session = Depends(get_db), actor: User = Depends(require_roles(*VIEW_ROLES))):
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return _alert_data(alert, db, True)


@router.patch("/{alert_id}/status")
def update_status(alert_id: int, payload: StatusUpdate, db: Session = Depends(get_db), actor: User = Depends(require_roles(*MANAGER_ROLES))):
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    previous = alert.status
    alert.status = payload.status
    alert.updated_by_id = actor.id
    alert.updated_at = datetime.now(timezone.utc)
    db.add(AuditLog(actor_user_id=actor.id, action="ALERT_STATUS_UPDATED", target_type="SecurityAlert", target_id=str(alert.id), status="SUCCESS", details={"from": previous, "to": payload.status}))
    db.commit()
    return _alert_data(alert, db, True)


@router.post("/{alert_id}/notes")
def add_note(alert_id: int, payload: NoteCreate, db: Session = Depends(get_db), actor: User = Depends(require_roles(*MANAGER_ROLES))):
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    clean_note = payload.note.strip()
    if not clean_note:
        raise HTTPException(status_code=422, detail="Note cannot be blank.")
    db.add(AlertIncidentNote(alert_id=alert.id, author_id=actor.id, note=clean_note))
    db.add(AuditLog(actor_user_id=actor.id, action="ALERT_NOTE_ADDED", target_type="SecurityAlert", target_id=str(alert.id), status="SUCCESS", details={"note_length": len(clean_note)}))
    db.commit()
    return _alert_data(alert, db, True)
