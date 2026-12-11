from datetime import datetime, timezone

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from .models import (
    SecurityIncident,
    IncidentStatus,
    Role
)


def get_incident_risk_summary(db: Session, user):

    # ==========================================
    # ROLE-BASED ACCESS CONTROL
    # ==========================================

    filters = []

    if user.role == Role.SECURITY_ANALYST:

        filters.append(
            SecurityIncident.assigned_to == user.id
        )

    elif user.role not in (
        Role.SOC_TEAM,
        Role.ADMINISTRATOR
    ):

        from fastapi import HTTPException

        raise HTTPException(
            status_code=403,
            detail="Incident access is not permitted."
        )

    # ==========================================
    # RETRIEVE INCIDENT DATA
    # ==========================================

    incidents = db.execute(
        select(
            SecurityIncident.status,
            SecurityIncident.risk_score,
            SecurityIncident.risk_level,
            SecurityIncident.priority,
            SecurityIncident.response_due_at,
            SecurityIncident.escalated_at
        ).where(*filters)
    ).all()

    now = datetime.now(timezone.utc)

    risk_distribution = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0,
        "UNASSESSED": 0
    }

    priority_distribution = {
        "P1": 0,
        "P2": 0,
        "P3": 0,
        "P4": 0,
        "UNASSIGNED": 0
    }

    status_distribution = {
        status.value: 0
        for status in IncidentStatus
    }

    active_statuses = {
        IncidentStatus.OPEN,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CONTAINED
    }

    active_incidents = 0
    active_critical = 0
    active_high = 0
    overdue_incidents = 0
    escalated_incidents = 0

    assessed_scores = []

    # ==========================================
    # CALCULATE SUMMARY
    # ==========================================

    for incident in incidents:

        status_distribution[
            incident.status.value
        ] += 1

        risk_level = (
            incident.risk_level
            if incident.risk_level in (
                "LOW", "MEDIUM", "HIGH", "CRITICAL"
            )
            else "UNASSESSED"
        )

        priority = (
            incident.priority
            if incident.priority in (
                "P1", "P2", "P3", "P4"
            )
            else "UNASSIGNED"
        )

        risk_distribution[risk_level] += 1

        priority_distribution[priority] += 1

        if incident.risk_score is not None:

            assessed_scores.append(
                incident.risk_score
            )

        if incident.escalated_at is not None:

            escalated_incidents += 1

        if incident.status in active_statuses:

            active_incidents += 1

            if risk_level == "CRITICAL":

                active_critical += 1

            elif risk_level == "HIGH":

                active_high += 1

        # Response deadline applies to incidents
        # still awaiting initial investigation.

        if (
            incident.status == IncidentStatus.OPEN
            and incident.response_due_at is not None
            and incident.response_due_at < now
        ):

            overdue_incidents += 1

    total_incidents = len(incidents)

    assessed_incidents = len(assessed_scores)

    average_risk_score = (
        round(
            sum(assessed_scores)
            / assessed_incidents,
            2
        )
        if assessed_incidents > 0
        else None
    )

    # ==========================================
    # SUMMARY RESPONSE
    # ==========================================

    return {
        "total_incidents": total_incidents,

        "active_incidents": active_incidents,

        "completed_incidents": (
            total_incidents - active_incidents
        ),

        "assessed_incidents": assessed_incidents,

        "unassessed_incidents": (
            total_incidents - assessed_incidents
        ),

        "active_critical_incidents": active_critical,

        "active_high_risk_incidents": active_high,

        "overdue_incidents": overdue_incidents,

        "escalated_incidents": escalated_incidents,

        "average_risk_score": average_risk_score,

        "risk_distribution": risk_distribution,

        "priority_distribution": priority_distribution,

        "status_distribution": status_distribution,

        "generated_at": now.isoformat()
    }