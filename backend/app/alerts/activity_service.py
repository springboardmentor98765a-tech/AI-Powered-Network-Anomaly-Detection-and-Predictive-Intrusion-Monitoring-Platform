
from sqlalchemy.orm import Session

from app.alerts.db_models import Incident,IncidentActivity
from app.models import User


def log_incident_activity(
    db: Session,
    incident_id: int,
    user_id: int | None,
    action: str,
    details: str | None = None,
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise ValueError("Incident not found")

    user = None
    if user_id is not None:
        user = db.query(User).filter(User.id == user_id).first()

    activity = IncidentActivity(
        incident_id=incident_id,
        user_id=user_id,
        action=action,
        details=details,
    )

    db.add(activity)
    db.commit()
    db.refresh(activity)

    return {
        "id": activity.id,
        "incident_id": activity.incident_id,
        "user_id": activity.user_id,
        "user_name": user.name if user else "System",
        "action": activity.action,
        "details": activity.details,
        "created_at": activity.created_at,
    }


def get_incident_activity(db: Session, incident_id: int):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        return None

    results = (
        db.query(IncidentActivity, User.name)
        .outerjoin(User, IncidentActivity.user_id == User.id)
        .filter(IncidentActivity.incident_id == incident_id)
        .order_by(IncidentActivity.created_at.desc())
        .all()
    )

    return [
        {
            "id": activity.id,
            "incident_id": activity.incident_id,
            "user_id": activity.user_id,
            "user_name": user_name or "System",
            "action": activity.action,
            "details": activity.details,
            "created_at": activity.created_at,
        }
        for activity, user_name in results
    ]
