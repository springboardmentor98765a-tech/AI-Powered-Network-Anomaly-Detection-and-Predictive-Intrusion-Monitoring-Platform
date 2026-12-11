from datetime import datetime, timezone, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    SecurityIncident,
    SecurityAlert,
    IncidentAlert,
    IncidentStatus
)

from .incident_risk_engine import assess_incident_risk


PRIORITY_RANK = {
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "P4": 4
}


def synchronize_incident_risk(
    db: Session,
    incident_id: int
):

    # ==========================================
    # RETRIEVE AND LOCK INCIDENT
    # ==========================================

    incident = db.scalar(
        select(SecurityIncident)
        .where(SecurityIncident.id == incident_id)
        .with_for_update()
    )

    if incident is None:

        raise ValueError("Security incident not found.")

    # ==========================================
    # PRESERVE COMPLETED INCIDENTS
    # ==========================================

    if incident.status in {
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED
    }:

        return {
            "incident_id": incident.id,
            "updated": False,
            "reason": "Incident lifecycle is completed.",
            "risk_score": incident.risk_score,
            "risk_level": incident.risk_level,
            "priority": incident.priority
        }

    # ==========================================
    # RETRIEVE LINKED SECURITY ALERTS
    # ==========================================

    statement = (
        select(SecurityAlert)
        .join(
            IncidentAlert,
            IncidentAlert.alert_id == SecurityAlert.id
        )
        .where(
            IncidentAlert.incident_id == incident.id
        )
    )

    alerts = db.scalars(statement).all()

    alert_scores = [
        alert.risk_score
        for alert in alerts
    ]

    # ==========================================
    # CALCULATE INCIDENT RISK
    # ==========================================

    result = assess_incident_risk(alert_scores)

    now = datetime.now(timezone.utc)

    previous_score = incident.risk_score

    previous_level = incident.risk_level

    previous_priority = incident.priority

    incident.risk_score = result["risk_score"]

    incident.risk_level = result["risk_level"]

    incident.priority = result["priority"]

    # ==========================================
    # DETECT PRIORITY ESCALATION
    # ==========================================

    priority_escalated = (
        previous_priority in PRIORITY_RANK
        and incident.priority in PRIORITY_RANK
        and PRIORITY_RANK[incident.priority]
        < PRIORITY_RANK[previous_priority]
    )

    # ==========================================
    # RESPONSE DEADLINE MANAGEMENT
    # ==========================================

    if result["response_minutes"] is not None:

        new_deadline = now + timedelta(
            minutes=result["response_minutes"]
        )

        if incident.response_due_at is None:

            incident.response_due_at = new_deadline

        elif priority_escalated:

            incident.response_due_at = min(
                incident.response_due_at,
                new_deadline
            )

    # ==========================================
    # RECORD ESCALATION DETAILS
    # ==========================================

    if priority_escalated:

        incident.escalated_at = now

        incident.escalation_reason = (
            f"Incident priority escalated from "
            f"{previous_priority} to {incident.priority}. "
            f"Risk score changed from "
            f"{previous_score} to {incident.risk_score} "
            "based on linked security alerts."
        )

    incident.updated_at = now

    db.flush()

    return {
        **result,

        "incident_id": incident.id,

        "updated": True,

        "previous_risk_score": previous_score,

        "previous_risk_level": previous_level,

        "previous_priority": previous_priority,

        "priority_escalated": priority_escalated,

        "response_due_at": (
            incident.response_due_at.isoformat()
            if incident.response_due_at
            else None
        ),

        "escalated_at": (
            incident.escalated_at.isoformat()
            if incident.escalated_at
            else None
        ),

        "escalation_reason": incident.escalation_reason
    }


def synchronize_linked_incidents(
    db: Session,
    alert_id: int
):

    statement = (
        select(IncidentAlert.incident_id)
        .where(
            IncidentAlert.alert_id == alert_id
        )
        .distinct()
        .order_by(IncidentAlert.incident_id)
    )

    incident_ids = db.scalars(statement).all()

    results = []

    for incident_id in incident_ids:

        result = synchronize_incident_risk(
            db=db,
            incident_id=incident_id
        )

        results.append(result)

    return {
        "alert_id": alert_id,

        "linked_incidents": len(incident_ids),

        "updated_incidents": sum(
            1 for result in results
            if result["updated"]
        ),

        "escalated_incidents": sum(
            1 for result in results
            if result.get("priority_escalated", False)
        ),

        "records": results
    }