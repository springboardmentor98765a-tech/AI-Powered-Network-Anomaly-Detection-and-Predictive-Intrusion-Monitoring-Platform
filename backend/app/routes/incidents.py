from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, Incident, SecurityAlert, User
from app.schemas.milestone3 import IncidentCreateRequest, IncidentUpdateRequest
from app.utils.permissions import admin_or_analyst, any_authenticated_role

router = APIRouter(
    prefix="/api/incidents",
    tags=["Incident Management"],
)


def format_incident(inc: Incident, db: Session) -> dict:
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == inc.alert_id).first()
    assignee = (
        db.query(User).filter(User.id == inc.assigned_to).first()
        if inc.assigned_to
        else None
    )
    history = (
        db.query(AuditLog)
        .filter(AuditLog.target_type == "INCIDENT", AuditLog.target_id == inc.id)
        .order_by(desc(AuditLog.timestamp))
        .limit(15)
        .all()
    )
    return {
        "id": inc.id,
        "alert_id": inc.alert_id,
        "assigned_to": inc.assigned_to,
        "assignee_name": assignee.full_name if assignee else None,
        "title": inc.title,
        "status": inc.status,
        "notes": inc.notes,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "alert": (
            {
                "id": alert.id,
                "attack_category": alert.attack_category,
                "source_ip": alert.source_ip,
                "dest_ip": alert.dest_ip,
                "src_port": alert.src_port,
                "dst_port": alert.dst_port,
                "protocol": alert.protocol,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "explanation": alert.explanation,
            }
            if alert
            else None
        ),
        "history": [
            {
                "id": h.id,
                "action": h.action,
                "actor_user_id": h.actor_user_id,
                "details": h.details,
                "timestamp": h.timestamp.isoformat() if h.timestamp else None,
            }
            for h in history
        ],
    }


@router.get("")
def list_incidents(
    status: Optional[str] = Query(default=None, pattern="^(NEW|INVESTIGATING|RESOLVED|FALSE POSITIVE)$"),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    q = db.query(Incident)
    if status:
        q = q.filter(Incident.status == status)
    total = q.count()
    items = (
        q.order_by(desc(Incident.created_at), desc(Incident.id))
        .offset(skip)
        .limit(limit)
        .all()
    )
    return {"total": total, "items": [format_incident(inc, db) for inc in items]}


@router.post("", status_code=201)
def create_incident(
    data: IncidentCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == data.alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Referenced security alert not found")

    if data.assigned_to:
        assignee = db.query(User).filter(User.id == data.assigned_to).first()
        if not assignee:
            raise HTTPException(status_code=404, detail="Assigned user not found")

    title = data.title or f"[{alert.severity}] {alert.attack_category} from {alert.source_ip}"
    inc = Incident(
        alert_id=alert.id,
        assigned_to=data.assigned_to or current_user.id,
        title=title,
        status="INVESTIGATING",
        notes=data.notes,
    )
    db.add(inc)
    alert.status = "INVESTIGATING"
    db.flush()

    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="INCIDENT_CREATED",
            target_type="INCIDENT",
            target_id=inc.id,
            status="SUCCESS",
            details={"alert_id": alert.id, "title": title},
        )
    )
    db.commit()
    db.refresh(inc)
    return format_incident(inc, db)


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return format_incident(inc, db)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: int,
    data: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    changes = {}
    if data.status:
        changes["old_status"] = inc.status
        changes["new_status"] = data.status
        inc.status = data.status
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == inc.alert_id).first()
        if alert:
            alert.status = data.status
    if data.assigned_to is not None:
        assignee = db.query(User).filter(User.id == data.assigned_to).first()
        if not assignee:
            raise HTTPException(status_code=404, detail="Assigned user not found")
        inc.assigned_to = data.assigned_to
        changes["assigned_to"] = data.assigned_to
    if data.notes is not None:
        inc.notes = data.notes
        changes["notes_updated"] = True

    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="INCIDENT_UPDATED",
            target_type="INCIDENT",
            target_id=inc.id,
            status="SUCCESS",
            details=changes,
        )
    )
    db.commit()
    db.refresh(inc)
    return format_incident(inc, db)
