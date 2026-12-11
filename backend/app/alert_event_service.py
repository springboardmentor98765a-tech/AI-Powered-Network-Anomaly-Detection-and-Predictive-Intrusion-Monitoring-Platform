from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    SecurityAlert,
    SecurityAlertEvent,
    AlertSource
)


def find_alert_event(
    db: Session,
    source: AlertSource,
    source_reference: str
):

    statement = select(SecurityAlertEvent).where(
        SecurityAlertEvent.source == source.value,
        SecurityAlertEvent.source_reference == source_reference
    )

    return db.scalar(statement)


def record_alert_event(
    db: Session,
    alert: SecurityAlert,
    source_reference: str,
    event_type: str,
    confidence: float | None = None,
    is_anomaly: bool | None = None
):

    if event_type not in {
        "CREATED",
        "CORRELATED",
        "ESCALATED"
    }:

        raise ValueError("Invalid alert event type.")

    source_reference = source_reference.strip()

    if not source_reference or len(source_reference) > 255:

        raise ValueError("Invalid event reference.")

    event = SecurityAlertEvent(
        alert_id=alert.id,
        source=alert.source.value,
        source_reference=source_reference,
        confidence_score=confidence,
        is_anomaly=is_anomaly,
        event_type=event_type,
        risk_score=alert.risk_score,
        priority=alert.priority
    )

    db.add(event)

    db.flush()

    return event