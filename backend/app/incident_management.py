from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from .models import (
    User,
    Role,
    ApprovalStatus,
    SecurityAlert,
    SecurityIncident,
    IncidentAlert,
    IncidentHistory,
    IncidentStatus
)

from .schemas import SecurityIncidentResponse


# ==========================================
# ROLE PERMISSIONS
# ==========================================

SUPERVISOR_ROLES = (
    Role.SOC_TEAM,
    Role.ADMINISTRATOR
)


def require_incident_supervisor(user):

    if user.role not in SUPERVISOR_ROLES:
        raise HTTPException(
            status_code=403,
            detail="Incident supervisor access is required."
        )


def check_incident_access(incident, user):

    if (
        user.role == Role.SECURITY_ANALYST
        and incident.assigned_to != user.id
    ):
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you."
        )


def require_investigator(incident, user):

    if user.role in SUPERVISOR_ROLES:
        return

    if (
        user.role == Role.SECURITY_ANALYST
        and incident.assigned_to == user.id
    ):
        return

    raise HTTPException(
        status_code=403,
        detail="You cannot modify this incident."
    )


# ==========================================
# INCIDENT HISTORY
# ==========================================

def record_history(
    db,
    incident_id,
    action,
    user,
    previous_status=None,
    new_status=None,
    previous_value=None,
    new_value=None,
    notes=None
):

    history = IncidentHistory(
        incident_id=incident_id,
        action=action,
        previous_status=previous_status,
        new_status=new_status,
        previous_value=previous_value,
        new_value=new_value,
        notes=notes,
        performed_by=user.id
    )

    db.add(history)


# ==========================================
# VALIDATE INVESTIGATOR
# ==========================================

def validate_investigator(db, user_id):

    investigator = db.get(User, user_id)

    if not investigator:
        raise HTTPException(
            status_code=404,
            detail="Investigator not found."
        )

    if (
        not investigator.is_active
        or investigator.approval_status
        != ApprovalStatus.APPROVED
        or investigator.role not in (
            Role.SECURITY_ANALYST,
            Role.SOC_TEAM
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="Selected investigator is not eligible."
        )

    return investigator


# ==========================================
# GET INCIDENT
# ==========================================

def get_incident(db, incident_id, user, lock=False):

    statement = select(SecurityIncident).where(
        SecurityIncident.id == incident_id
    )

    if lock:
        statement = statement.with_for_update()

    incident = db.scalar(statement)

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found."
        )

    check_incident_access(incident, user)

    return incident


# ==========================================
# INCIDENT SUMMARY
# ==========================================

def get_incident_summary(db, user):

    statement = select(
        SecurityIncident.status,
        func.count(SecurityIncident.id)
    )

    if user.role == Role.SECURITY_ANALYST:
        statement = statement.where(
            SecurityIncident.assigned_to == user.id
        )

    rows = db.execute(
        statement.group_by(SecurityIncident.status)
    ).all()

    distribution = {
        status.value: 0
        for status in IncidentStatus
    }

    for status, count in rows:
        distribution[status.value] = count

    return {
        "total_incidents": sum(distribution.values()),
        "status_distribution": distribution
    }


# ==========================================
# LIST INCIDENTS
# ==========================================

def get_incidents(
    db,
    user,
    status=None,
    severity=None,
    page=1,
    page_size=10
):

    filters = []

    if user.role == Role.SECURITY_ANALYST:
        filters.append(
            SecurityIncident.assigned_to == user.id
        )

    if status is not None:
        filters.append(
            SecurityIncident.status == status
        )

    if severity is not None:
        filters.append(
            SecurityIncident.severity == severity
        )

    total = db.scalar(
        select(func.count(SecurityIncident.id))
        .where(*filters)
    ) or 0

    incidents = db.scalars(
        select(SecurityIncident)
        .where(*filters)
        .order_by(SecurityIncident.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "page": page,
        "page_size": page_size,
        "total_records": total,
        "total_pages": (
            total + page_size - 1
        ) // page_size,
        "records": [
            SecurityIncidentResponse.model_validate(item)
            for item in incidents
        ]
    }


# ==========================================
# CREATE INCIDENT
# ==========================================

def create_incident(db, data, user):

    require_incident_supervisor(user)

    title = data.title.strip()
    description = data.description.strip()

    if len(title) < 3 or len(description) < 5:
        raise HTTPException(
            status_code=400,
            detail="Valid title and description are required."
        )

    if data.assigned_to is not None:
        validate_investigator(
            db,
            data.assigned_to
        )

    alert_ids = list(dict.fromkeys(data.alert_ids))

    for alert_id in alert_ids:

        if not db.get(SecurityAlert, alert_id):
            raise HTTPException(
                status_code=404,
                detail=f"Alert {alert_id} not found."
            )

    incident = SecurityIncident(
        title=title,
        description=description,
        severity=data.severity,
        status=IncidentStatus.OPEN,
        created_by=user.id,
        assigned_to=data.assigned_to
    )

    db.add(incident)
    db.flush()

    record_history(
        db,
        incident.id,
        "CREATED",
        user,
        new_status=IncidentStatus.OPEN.value
    )

    if data.assigned_to is not None:
        record_history(
            db,
            incident.id,
            "ASSIGNED",
            user,
            new_value=str(data.assigned_to)
        )

    for alert_id in alert_ids:

        db.add(
            IncidentAlert(
                incident_id=incident.id,
                alert_id=alert_id,
                linked_by=user.id
            )
        )

        record_history(
            db,
            incident.id,
            "ALERT_LINKED",
            user,
            new_value=str(alert_id)
        )

    db.commit()
    db.refresh(incident)

    return incident


# ==========================================
# UPDATE INCIDENT STATUS
# ==========================================

def update_incident_status(
    db,
    incident_id,
    new_status,
    notes,
    user
):

    incident = get_incident(
        db, incident_id, user, lock=True
    )

    require_investigator(incident, user)

    transitions = {
        IncidentStatus.OPEN:
            IncidentStatus.INVESTIGATING,

        IncidentStatus.INVESTIGATING:
            IncidentStatus.CONTAINED,

        IncidentStatus.CONTAINED:
            IncidentStatus.RESOLVED,

        IncidentStatus.RESOLVED:
            IncidentStatus.CLOSED
    }

    if transitions.get(incident.status) != new_status:
        raise HTTPException(
            status_code=409,
            detail="Invalid incident status transition."
        )

    if new_status in (
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED
    ):
        require_incident_supervisor(user)

    notes = (notes or "").strip()

    if new_status in (
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED
    ) and not notes:

        raise HTTPException(
            status_code=400,
            detail="Containment or resolution notes are required."
        )

    previous_status = incident.status.value

    incident.status = new_status

    now = datetime.now(timezone.utc)

    if new_status == IncidentStatus.CONTAINED:
        incident.contained_at = now

    if new_status == IncidentStatus.RESOLVED:
        incident.resolved_by = user.id
        incident.resolved_at = now
        incident.resolution_notes = notes

    if new_status == IncidentStatus.CLOSED:
        incident.closed_by = user.id
        incident.closed_at = now

    record_history(
        db,
        incident.id,
        "STATUS_UPDATED",
        user,
        previous_status=previous_status,
        new_status=new_status.value,
        notes=notes or None
    )

    db.commit()
    db.refresh(incident)

    return incident


# ==========================================
# ASSIGN INCIDENT
# ==========================================

def assign_incident(
    db,
    incident_id,
    assigned_to,
    user
):

    require_incident_supervisor(user)

    incident = get_incident(
        db, incident_id, user, lock=True
    )

    if incident.status in (
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED
    ):
        raise HTTPException(
            status_code=409,
            detail="This incident cannot be reassigned."
        )

    validate_investigator(db, assigned_to)

    previous = incident.assigned_to

    if previous == assigned_to:
        return incident

    incident.assigned_to = assigned_to

    record_history(
        db,
        incident.id,
        "ASSIGNED",
        user,
        previous_value=(
            str(previous) if previous is not None else None
        ),
        new_value=str(assigned_to)
    )

    db.commit()
    db.refresh(incident)

    return incident


# ==========================================
# LINK ALERT
# ==========================================

def link_incident_alert(
    db,
    incident_id,
    alert_id,
    user
):

    require_incident_supervisor(user)

    incident = get_incident(
        db, incident_id, user, lock=True
    )

    if incident.status in (
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED
    ):
        raise HTTPException(
            status_code=409,
            detail="Cannot link alerts to this incident."
        )

    if not db.get(SecurityAlert, alert_id):
        raise HTTPException(
            status_code=404,
            detail="Alert not found."
        )

    existing = db.scalar(
        select(IncidentAlert).where(
            IncidentAlert.incident_id == incident_id,
            IncidentAlert.alert_id == alert_id
        )
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Alert is already linked."
        )

    link = IncidentAlert(
        incident_id=incident_id,
        alert_id=alert_id,
        linked_by=user.id
    )

    db.add(link)

    record_history(
        db,
        incident_id,
        "ALERT_LINKED",
        user,
        new_value=str(alert_id)
    )

    db.commit()
    db.refresh(link)

    return link


# ==========================================
# ADD INVESTIGATION NOTE
# ==========================================

def add_incident_note(
    db,
    incident_id,
    notes,
    user
):

    incident = get_incident(
        db, incident_id, user, lock=True
    )

    require_investigator(incident, user)

    if incident.status == IncidentStatus.CLOSED:
        raise HTTPException(
            status_code=409,
            detail="Closed incidents cannot be modified."
        )

    notes = notes.strip()

    if not notes:
        raise HTTPException(
            status_code=400,
            detail="Investigation note is required."
        )

    record_history(
        db,
        incident_id,
        "NOTE_ADDED",
        user,
        notes=notes
    )

    db.commit()

    return {
        "message": "Investigation note added successfully."
    }


# ==========================================
# GET LINKED ALERTS
# ==========================================

def get_incident_alerts(db, incident_id, user):

    get_incident(db, incident_id, user)

    return db.scalars(
        select(IncidentAlert)
        .where(IncidentAlert.incident_id == incident_id)
        .order_by(IncidentAlert.id)
    ).all()


# ==========================================
# GET INCIDENT HISTORY
# ==========================================

def get_incident_history(db, incident_id, user):

    get_incident(db, incident_id, user)

    return db.scalars(
        select(IncidentHistory)
        .where(
            IncidentHistory.incident_id == incident_id
        )
        .order_by(IncidentHistory.id)
    ).all()


# ==========================================
# AVAILABLE INVESTIGATORS
# ==========================================

def get_incident_investigators(db, user):

    require_incident_supervisor(user)

    investigators = db.scalars(
        select(User).where(
            User.is_active.is_(True),
            User.approval_status == ApprovalStatus.APPROVED,
            User.role.in_([
                Role.SECURITY_ANALYST,
                Role.SOC_TEAM
            ])
        )
        .order_by(User.full_name)
    ).all()

    return [
        {
            "id": item.id,
            "full_name": item.full_name,
            "role": item.role.value
        }
        for item in investigators
    ]