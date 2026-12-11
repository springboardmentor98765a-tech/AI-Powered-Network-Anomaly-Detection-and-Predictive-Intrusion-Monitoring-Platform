from datetime import datetime, timezone

from sqlalchemy import select, func
from sqlalchemy.orm import Session

from .models import SecurityAlert, AlertStatus


def get_risk_summary(db: Session):

    now = datetime.now(timezone.utc)

    def count_alerts(*conditions):

        return db.scalar(
            select(func.count(SecurityAlert.id))
            .where(*conditions)
        ) or 0

    active = SecurityAlert.status != AlertStatus.RESOLVED

    return {
        "total_alerts": count_alerts(),

        "active_alerts": count_alerts(active),

        "resolved_alerts": count_alerts(
            SecurityAlert.status == AlertStatus.RESOLVED
        ),

        "assessed_alerts": count_alerts(
            SecurityAlert.risk_score.is_not(None)
        ),

        "unassessed_alerts": count_alerts(
            SecurityAlert.risk_score.is_(None)
        ),

        "risk_distribution": {
            level: count_alerts(
                SecurityAlert.risk_level == level
            )
            for level in [
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL"
            ]
        },

        "priority_distribution": {
            priority: count_alerts(
                SecurityAlert.priority == priority
            )
            for priority in ["P1", "P2", "P3", "P4"]
        },

        "active_critical_alerts": count_alerts(
            active,
            SecurityAlert.risk_level == "CRITICAL"
        ),

        "active_high_risk_alerts": count_alerts(
            active,
            SecurityAlert.risk_level == "HIGH"
        ),

        "overdue_alerts": count_alerts(
            SecurityAlert.status == AlertStatus.NEW,
            SecurityAlert.response_due_at.is_not(None),
            SecurityAlert.response_due_at < now
        ),

        "average_risk_score": round(
            float(
                db.scalar(
                    select(func.avg(SecurityAlert.risk_score))
                ) or 0
            ),
            2
        ),

        "generated_at": now.isoformat()
    }