
"""Module 6: Historical Security Intelligence and Analytics."""

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.db.database import get_db
from app.models import Alert, Incident, User


router = APIRouter(
    prefix="/analytics",
    tags=["Module 6 - Security Analytics"],
)

ALLOWED_DAYS = (7, 30, 90)


def _utc(value):
    """Normalize database timestamps to UTC."""
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _minutes(start, end):
    """Calculate elapsed minutes between two timestamps."""
    start = _utc(start)
    end = _utc(end)

    if start is None or end is None or end < start:
        return None

    return round(
        (end - start).total_seconds() / 60,
        2,
    )


def _average(values):
    """Calculate an average without inventing missing values."""
    if not values:
        return None

    return round(sum(values) / len(values), 2)


def _period_counts(alerts, start, days):
    """
    Generate exactly the requested number of daily buckets.

    The selected period includes today and the preceding days.
    Dates with no alerts are returned with a count of zero.
    """
    counts = {}

    for offset in range(days):
        day = start.date() + timedelta(days=offset)
        counts[day.isoformat()] = 0

    for alert in alerts:
        created = _utc(alert.created_at)

        if created is None:
            continue

        day_key = created.date().isoformat()

        if day_key in counts:
            counts[day_key] += 1

    return [
        {"date": day, "alerts": count}
        for day, count in counts.items()
    ]


@router.get("/intelligence")
def security_intelligence(
    days: int = Query(default=7),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """
    Generate historical security analytics from persisted alerts
    and incident records.

    Admin:
        Organization-level analytics.

    Analyst:
        Unassigned and personally assigned alerts.

    Viewer:
        Read-only organization-level analytics.
    """

    # ---------------------------------------------------------
    # 1. Validate requested reporting period
    # ---------------------------------------------------------

    if days not in ALLOWED_DAYS:
        raise HTTPException(
            status_code=422,
            detail="Days must be 7, 30 or 90",
        )

    # ---------------------------------------------------------
    # 2. Calculate exact calendar reporting periods
    # ---------------------------------------------------------

    now = datetime.now(timezone.utc)

    today_start = now.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0,
    )

    # Exactly 7, 30 or 90 calendar dates, including today.
    current_start = today_start - timedelta(days=days - 1)

    # Equally sized preceding reporting period.
    previous_start = current_start - timedelta(days=days)

    # ---------------------------------------------------------
    # 3. Retrieve persisted alert records
    # ---------------------------------------------------------

    rows = db.scalars(
        select(Alert).order_by(Alert.created_at.asc())
    ).all()

    # Analysts can view unassigned alerts and their own alerts.
    if user.role_id == 2:
        rows = [
            row
            for row in rows
            if row.assigned_to in (None, user.id)
        ]

    # ---------------------------------------------------------
    # 4. Separate current and previous reporting periods
    # ---------------------------------------------------------

    current = []
    previous = []

    for row in rows:
        created = _utc(row.created_at)

        if created is None:
            continue

        if current_start <= created <= now:
            current.append(row)

        elif previous_start <= created < current_start:
            previous.append(row)

    current_ids = {
        row.id for row in current
    }

    # ---------------------------------------------------------
    # 5. Retrieve associated incident records
    # ---------------------------------------------------------

    incidents = db.scalars(
        select(Incident)
    ).all()

    incident_by_alert = {
        incident.alert_id: incident
        for incident in incidents
        if incident.alert_id in current_ids
    }

    # ---------------------------------------------------------
    # 6. Calculate security classifications
    # ---------------------------------------------------------

    severity_counts = Counter(
        row.severity for row in current
    )

    category_counts = Counter(
        row.category or "Unclassified"
        for row in current
    )

    source_counts = Counter(
        row.source_ip
        for row in current
        if row.source_ip
    )

    alert_status_counts = Counter(
        row.status for row in current
    )

    risk_values = [
        float(row.risk_score)
        for row in current
        if row.risk_score is not None
    ]

    # ---------------------------------------------------------
    # 7. Calculate SOC response performance
    # ---------------------------------------------------------

    acknowledgement_times = []
    resolution_times = []

    for alert in current:

        # Mean time to acknowledge.
        if alert.acknowledged_at:
            elapsed = _minutes(
                alert.created_at,
                alert.acknowledged_at,
            )

            if elapsed is not None:
                acknowledgement_times.append(elapsed)

        # Mean time to resolve.
        incident = incident_by_alert.get(alert.id)

        if incident and incident.resolved_at:
            elapsed = _minutes(
                incident.created_at,
                incident.resolved_at,
            )

            if elapsed is not None:
                resolution_times.append(elapsed)

    # ---------------------------------------------------------
    # 8. Calculate incident resolution statistics
    # ---------------------------------------------------------

    resolved_count = sum(
        1
        for row in current
        if row.status in ("Resolved", "Closed")
    )

    total_detections = len(current)
    previous_detections = len(previous)

    if previous_detections:
        period_change = round(
            (
                (total_detections - previous_detections)
                / previous_detections
            ) * 100,
            1,
        )
    else:
        period_change = None

    resolution_rate = (
        round(
            (resolved_count / total_detections) * 100,
            1,
        )
        if total_detections
        else None
    )

    # ---------------------------------------------------------
    # 9. Calculate analyst workload
    # ---------------------------------------------------------

    analyst_counts = Counter()

    assigned_user_ids = {
        row.assigned_to
        for row in current
        if row.assigned_to is not None
    }

    if assigned_user_ids:
        users = db.scalars(
            select(User).where(
                User.id.in_(assigned_user_ids)
            )
        ).all()
    else:
        users = []

    user_names = {
        item.id: item.full_name
        for item in users
    }

    for row in current:
        if row.assigned_to is not None:
            analyst_counts[row.assigned_to] += 1

    analyst_workload = [
        {
            "analyst": user_names.get(
                user_id,
                f"User #{user_id}",
            ),
            "alerts": count,
        }
        for user_id, count in analyst_counts.most_common(8)
    ]

    # ---------------------------------------------------------
    # 10. Generate exactly N daily attack-trend buckets
    # ---------------------------------------------------------

    attack_trend = _period_counts(
        current,
        current_start,
        days,
    )

    # ---------------------------------------------------------
    # 11. Generate security intelligence response
    # ---------------------------------------------------------

    return {
        "window_days": days,

        "generated_at": now.isoformat(),

        "data_scope": (
            "Persisted NetShield alert and incident records"
        ),

        "summary": {
            "detections": total_detections,

            "previous_period_detections": previous_detections,

            "period_change_percent": period_change,

            "average_risk_score": _average(risk_values),

            "critical": severity_counts.get("Critical", 0),

            "high": severity_counts.get("High", 0),

            "medium": severity_counts.get("Medium", 0),

            "resolved": resolved_count,

            "open": total_detections - resolved_count,

            "resolution_rate_percent": resolution_rate,
        },

        "attack_trend": attack_trend,

        "category_distribution": [
            {
                "category": name,
                "count": count,
            }
            for name, count in category_counts.most_common(8)
        ],

        "top_sources": [
            {
                "source_ip": ip,
                "detections": count,
            }
            for ip, count in source_counts.most_common(10)
        ],

        "severity_distribution": [
            {
                "severity": name,
                "count": severity_counts.get(name, 0),
            }
            for name in ("Critical", "High", "Medium")
        ],

        "alert_status_distribution": [
            {
                "status": name,
                "count": count,
            }
            for name, count in alert_status_counts.most_common()
        ],

        "incident_status": [
            {
                "status": name,
                "count": count,
            }
            for name, count in Counter(
                incident.status
                for incident in incident_by_alert.values()
            ).most_common()
        ],

        "soc_performance": {
            "mean_time_to_acknowledge_minutes": _average(
                acknowledgement_times
            ),

            "mean_time_to_resolve_minutes": _average(
                resolution_times
            ),

            "acknowledged_records": len(
                acknowledgement_times
            ),

            "resolved_records_with_timestamps": len(
                resolution_times
            ),

            "assigned_alerts": sum(
                analyst_counts.values()
            ),

            "unassigned_alerts": sum(
                1
                for row in current
                if row.assigned_to is None
            ),

            "analyst_workload": analyst_workload,
        },

        "methodology": {
            "detections": (
                "Persisted, correlated NetShield alerts "
                "created within the selected reporting period."
            ),

            "attack_categories": (
                "Alert category labels recorded by the "
                "NetShield detection system."
            ),

            "source_ranking": (
                "Source IP frequency among persisted alerts. "
                "This does not establish attacker attribution."
            ),

            "response_times": (
                "Calculated only when acknowledgement and "
                "resolution timestamps are available."
            ),

            "risk_score": (
                "Average recorded alert risk score. "
                "This is not a separately calibrated "
                "enterprise security posture score."
            ),

            "traffic_history": (
                "Live packet capture is excluded because "
                "its buffer is session-scoped rather than "
                "a persistent historical traffic database."
            ),

            "period_comparison": (
                "Compares the selected calendar period "
                "with the equally sized preceding period."
            ),
        },
    }
