from fastapi import HTTPException

from sqlalchemy import select, func

from sqlalchemy.orm import Session

from .models import (
    SecurityAlert,
    SecurityAlertEvent
)


def get_alert_event_history(
    db: Session,
    alert_id: int,
    page: int = 1,
    page_size: int = 20
):

    alert = db.get(SecurityAlert, alert_id)

    if alert is None:

        raise HTTPException(
            status_code=404,
            detail="Security alert not found."
        )

    total_events = db.scalar(
        select(func.count(SecurityAlertEvent.id))
        .where(
            SecurityAlertEvent.alert_id == alert_id
        )
    ) or 0

    statement = (
        select(SecurityAlertEvent)
        .where(
            SecurityAlertEvent.alert_id == alert_id
        )
        .order_by(
            SecurityAlertEvent.created_at.desc(),
            SecurityAlertEvent.id.desc()
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    )

    events = db.scalars(statement).all()

    return {
        "alert_id": alert.id,

        "attack_type": alert.attack_type,

        "risk_score": alert.risk_score,

        "risk_level": alert.risk_level,

        "priority": alert.priority,

        "status": alert.status.value,

        "occurrence_count": alert.occurrence_count,

        "correlation_key": alert.correlation_key,

        "last_seen_at": alert.last_seen_at,

        "response_due_at": alert.response_due_at,

        "page": page,

        "page_size": page_size,

        "total_events": total_events,

        "total_pages": (
            (total_events + page_size - 1)
            // page_size
        ),

        "records": [
            {
                "event_id": event.id,

                "source": event.source,

                "source_reference": event.source_reference,

                "event_type": event.event_type,

                "confidence_score": event.confidence_score,

                "is_anomaly": event.is_anomaly,

                "risk_score": event.risk_score,

                "priority": event.priority,

                "created_at": event.created_at
            }

            for event in events
        ]
    }