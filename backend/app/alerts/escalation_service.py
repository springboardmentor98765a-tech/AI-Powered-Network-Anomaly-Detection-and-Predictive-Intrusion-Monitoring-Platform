"""Automatic, one-time SLA escalation for overdue incidents."""

from datetime import datetime, timezone

from sqlalchemy import func

from app.alerts.db_models import (
    Incident,
    IncidentActivity,
    SecurityNotification,
    Alert,
)
from app.models import User, Role


def _utc(value):
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def process_sla_escalations(db):
    """
    Escalate each incident once when its response or resolution SLA
    is overdue.

    IncidentActivity is used as the record to prevent the same
    incident from being escalated repeatedly.
    """

    now = datetime.now(timezone.utc)

    candidates = (
        db.query(Incident, Alert)
        .join(Alert, Incident.alert_id == Alert.id)
        .filter(
            ~Incident.status.in_(["Resolved", "Closed"])
        )
        .all()
    )

    administrators = (
        db.query(User)
        .join(User.roles)
        .join(Role)
        .filter(
            func.lower(User.status) == "active",
            func.lower(Role.role_name) == "administrator",
        )
        .distinct()
        .all()
    )

    escalated = 0

    for incident, alert in candidates:

        response_due = _utc(incident.response_due_at)
        resolution_due = _utc(incident.resolution_due_at)

        first_response = _utc(
            incident.first_response_at
        )

        resolved_at = _utc(
            incident.resolved_at
        )

        reasons = []

        # Check response SLA
        if (
            response_due
            and first_response is None
            and now > response_due
        ):
            reasons.append("Response SLA overdue")

        elif (
            response_due
            and first_response
            and first_response > response_due
        ):
            reasons.append("Response SLA was breached")

        # Check resolution SLA
        if (
            resolution_due
            and resolved_at is None
            and now > resolution_due
        ):
            reasons.append("Resolution SLA overdue")

        elif (
            resolution_due
            and resolved_at
            and resolved_at > resolution_due
        ):
            reasons.append("Resolution SLA was breached")

        if not reasons:
            continue

        # Prevent duplicate escalation
        already_escalated = (
            db.query(IncidentActivity.id)
            .filter(
                IncidentActivity.incident_id == incident.id,
                IncidentActivity.action == "SLA Escalated",
            )
            .first()
        )

        if already_escalated:
            continue

        reason_text = "; ".join(reasons)

        details = (
            f"Automatically escalated: {reason_text}. "
            f"Incident severity: {alert.severity}."
        )

        # Record escalation in incident activity
        db.add(
            IncidentActivity(
                incident_id=incident.id,
                user_id=None,
                action="SLA Escalated",
                details=details,
            )
        )

        # Notify administrators
        recipients = {
            person.id: person
            for person in administrators
        }

        # Also notify the assigned analyst
        if incident.assigned_to:

            assigned_user = (
                db.query(User)
                .filter(
                    User.id == incident.assigned_to,
                    func.lower(User.status) == "active",
                )
                .first()
            )

            if assigned_user:
                recipients[assigned_user.id] = assigned_user

        for recipient in recipients.values():

            db.add(
                SecurityNotification(
                    user_id=recipient.id,
                    alert_id=incident.alert_id,
                    title=f"SLA Escalation: Incident #{incident.id}",
                    message=(
                        f"Incident #{incident.id} "
                        f"({incident.title}) requires attention. "
                        f"{reason_text}."
                    ),
                    is_read=False,
                )
            )

        escalated += 1

    if escalated:
        db.commit()

    return escalated