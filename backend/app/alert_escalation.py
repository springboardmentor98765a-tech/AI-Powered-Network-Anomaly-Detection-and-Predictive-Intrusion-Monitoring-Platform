from datetime import datetime, timezone, timedelta

from .models import SecurityAlert, AlertStatus

from .risk_service import apply_alert_risk


PRIORITY_RANK = {
    "P1": 1,
    "P2": 2,
    "P3": 3,
    "P4": 4
}


def escalate_correlated_alert(
    alert: SecurityAlert,
    confidence: float | None = None,
    is_anomaly: bool | None = None
):

    if alert.status == AlertStatus.RESOLVED:

        raise ValueError(
            "Resolved alerts cannot be escalated."
        )

    now = datetime.now(timezone.utc)

    previous_score = alert.risk_score

    previous_level = alert.risk_level

    previous_priority = alert.priority

    previous_deadline = alert.response_due_at

    previous_factors = dict(alert.risk_factors or {})

    # Increase occurrence count

    alert.occurrence_count = (
        alert.occurrence_count or 1
    ) + 1

    alert.last_seen_at = now

    # Preserve strongest available confidence

    if confidence is not None:

        if not 0 <= confidence <= 1:

            raise ValueError("Invalid confidence score.")

        if alert.confidence_score is None:

            alert.confidence_score = confidence

        else:

            alert.confidence_score = max(
                alert.confidence_score,
                confidence
            )

    # Preserve positive anomaly evidence

    if is_anomaly is True:

        alert.is_anomaly = True

    elif alert.is_anomaly is None:

        alert.is_anomaly = is_anomaly

    # Preserve the original ML classification
    # during risk recalculation.

    display_attack_type = alert.attack_type

    alert.attack_type = previous_factors.get(
        "ml_predicted_class",
        display_attack_type
    )

    try:

        result = apply_alert_risk(alert)

    finally:

        alert.attack_type = display_attack_type

    # Determine whether security priority increased

    priority_escalated = (
        previous_priority in PRIORITY_RANK
        and PRIORITY_RANK[alert.priority]
        < PRIORITY_RANK[previous_priority]
    )

    # Shorten the response deadline when an
    # unacknowledged alert becomes more urgent.

    if priority_escalated and alert.status == AlertStatus.NEW:

        new_deadline = now + timedelta(
            minutes=result["response_minutes"]
        )

        if previous_deadline is None:

            alert.response_due_at = new_deadline

        else:

            alert.response_due_at = min(
                previous_deadline,
                new_deadline
            )

    # Preserve ML metadata and record escalation details

    alert.risk_factors = {
        **previous_factors,
        **alert.risk_factors,
        "correlation_policy_version": "1.0.0",
        "previous_risk_score": previous_score,
        "previous_risk_level": previous_level,
        "previous_priority": previous_priority,
        "priority_escalated": priority_escalated,
        "last_correlation_at": now.isoformat()
    }

    alert.updated_at = now

    return {
        "alert_id": alert.id,
        "correlated": True,
        "occurrence_count": alert.occurrence_count,
        "previous_risk_score": previous_score,
        "risk_score": alert.risk_score,
        "previous_risk_level": previous_level,
        "risk_level": alert.risk_level,
        "previous_priority": previous_priority,
        "priority": alert.priority,
        "priority_escalated": priority_escalated,
        "response_due_at": (
            alert.response_due_at.isoformat()
            if alert.response_due_at
            else None
        )
    }