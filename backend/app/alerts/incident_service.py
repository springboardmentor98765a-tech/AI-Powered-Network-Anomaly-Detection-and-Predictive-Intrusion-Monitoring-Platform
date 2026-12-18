
from datetime import datetime, timezone, timedelta

from sqlalchemy.orm import Session

from app.alerts.db_models import Alert, Incident
from app.models import User


# ==========================================
# SLA CONFIGURATION
# ==========================================

SLA_RULES = {
    "Critical": {
        "response_minutes": 15,
        "resolution_hours": 4,
    },
    "High": {
        "response_minutes": 30,
        "resolution_hours": 8,
    },
    "Medium": {
        "response_minutes": 120,
        "resolution_hours": 24,
    },
    "Low": {
        "response_minutes": 240,
        "resolution_hours": 72,
    },
}


# ==========================================
# CREATE INCIDENT WITH AUTOMATIC SLA
# ==========================================

def create_incident(db: Session, alert_id: int):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()

    if not alert:
        return None, "Alert not found"

    existing = (
        db.query(Incident)
        .filter(Incident.alert_id == alert_id)
        .first()
    )

    if existing:
        return existing, "Incident already exists for this alert"

    # Calculate SLA deadlines
    now = datetime.now(timezone.utc)

    sla = SLA_RULES.get(alert.severity, SLA_RULES["Medium"])

    response_due_at = now + timedelta(
        minutes=sla["response_minutes"]
    )

    resolution_due_at = now + timedelta(
        hours=sla["resolution_hours"]
    )

    incident = Incident(
        alert_id=alert.id,
        title=f"Investigation: {alert.title}",
        description=alert.description,
        status="Open",
        response_due_at=response_due_at,
        resolution_due_at=resolution_due_at,
    )

    try:
        db.add(incident)
        db.commit()
        db.refresh(incident)

        return incident, "Incident created successfully with SLA deadlines"

    except Exception:
        db.rollback()
        raise


# ==========================================
# UPDATE INCIDENT
# ==========================================

def update_incident(db: Session, incident_id: int, updates: dict):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        return None, "Incident not found"

    allowed_fields = {
        "assigned_to",
        "status",
        "investigation_notes",
        "resolution_notes",
    }

    if not set(updates).issubset(allowed_fields):
        return None, "Invalid incident update fields"

    # Validate assigned user
    if "assigned_to" in updates:
        assigned_to = updates["assigned_to"]

        if assigned_to is not None:
            user = db.query(User).filter(User.id == assigned_to).first()

            if not user or user.status != "active":
                return None, "Assigned user does not exist or is inactive"

            allowed_roles = {
                "administrator",
                "security_analyst",
                "team_lead",
            }

            user_roles = {role.role_name for role in user.roles}

            if not user_roles.intersection(allowed_roles):
                return None, "User does not have an eligible assignment role"

    # Validate status
    allowed_statuses = {
        "Open",
        "Investigating",
        "Resolved",
        "Closed",
    }

    if "status" in updates:
        if updates["status"] not in allowed_statuses:
            return None, "Invalid incident status"

    # Automatically record first response time
    now = datetime.now(timezone.utc)

    if (
        updates.get("status") == "Investigating"
        and incident.first_response_at is None
    ):
        incident.first_response_at = now

    # Automatically record resolution time
    if (
        updates.get("status") in {"Resolved", "Closed"}
        and incident.resolved_at is None
    ):
        incident.resolved_at = now

    # Update only supplied fields
    for field, value in updates.items():
        setattr(incident, field, value)

    try:
        db.commit()
        db.refresh(incident)

        return incident, "Incident updated successfully"

    except Exception:
        db.rollback()
        raise
