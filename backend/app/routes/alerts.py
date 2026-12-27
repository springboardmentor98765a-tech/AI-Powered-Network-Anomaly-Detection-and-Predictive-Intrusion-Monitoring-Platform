from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, SecurityAlert, User
from app.schemas.milestone3 import AlertUpdateRequest
from app.utils.permissions import admin_or_analyst, any_authenticated_role

router = APIRouter(
    prefix="/api/alerts",
    tags=["Security Alerts"],
)


def format_alert(a: SecurityAlert) -> dict:
    return {
        "id": a.id,
        "anomaly_id": a.anomaly_id,
        "prediction_id": a.prediction_id,
        "attack_category": a.attack_category,
        "source_ip": a.source_ip,
        "dest_ip": a.dest_ip,
        "src_port": a.src_port,
        "dst_port": a.dst_port,
        "protocol": a.protocol,
        "severity": a.severity,
        "risk_score": a.risk_score,
        "explanation": a.explanation,
        "status": a.status,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "updated_at": a.updated_at.isoformat() if a.updated_at else None,
    }


@router.get("")
def list_alerts(
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$"),
    attack_category: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None, pattern="^(NEW|INVESTIGATING|RESOLVED|FALSE POSITIVE)$"),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    q = db.query(SecurityAlert)
    if severity:
        q = q.filter(SecurityAlert.severity == severity)
    if attack_category and attack_category != "ALL":
        q = q.filter(SecurityAlert.attack_category == attack_category)
    if status:
        q = q.filter(SecurityAlert.status == status)
    if search:
        pattern = f"%{search.strip()}%"
        q = q.filter(
            or_(
                SecurityAlert.source_ip.ilike(pattern),
                SecurityAlert.dest_ip.ilike(pattern),
                SecurityAlert.attack_category.ilike(pattern),
                SecurityAlert.protocol.ilike(pattern),
                SecurityAlert.explanation.ilike(pattern),
            )
        )
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            q = q.filter(SecurityAlert.created_at >= dt_from)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_from format (use ISO-8601)")
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            q = q.filter(SecurityAlert.created_at <= dt_to)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date_to format (use ISO-8601)")

    total = q.count()
    items = (
        q.order_by(desc(SecurityAlert.created_at), desc(SecurityAlert.id))
        .offset(skip)
        .limit(limit)
        .all()
    )
    return {"total": total, "items": [format_alert(a) for a in items]}


@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return format_alert(alert)


@router.patch("/{alert_id}")
def update_alert(
    alert_id: int,
    data: AlertUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    old_status = alert.status
    alert.status = data.status
    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="ALERT_STATUS_UPDATED",
            target_type="SECURITY_ALERT",
            target_id=alert.id,
            status="SUCCESS",
            details={"old_status": old_status, "new_status": data.status, "notes": data.notes},
        )
    )
    db.commit()
    db.refresh(alert)
    return format_alert(alert)
