# ==========================================
# NETSHIELD AI - RISK INTEGRATION SERVICE
# ==========================================

from datetime import datetime, timezone, timedelta

from .models import SecurityAlert, AlertStatus
from .risk_engine import assess_risk


# ==========================================
# APPLY RISK ASSESSMENT TO SECURITY ALERT
# ==========================================

def apply_alert_risk(alert: SecurityAlert):

    result = assess_risk(
        attack_type=alert.attack_type,
        confidence=alert.confidence_score,
        is_anomaly=alert.is_anomaly is True,
        occurrence_count=(
            alert.occurrence_count
            if alert.occurrence_count is not None
            else 1
        ),
        asset_criticality=(
            alert.asset_criticality or "UNKNOWN"
        )
    )

    alert.risk_score = result["risk_score"]

    alert.risk_level = result["risk_level"]

    alert.priority = result["priority"]

    alert.risk_policy_version = result["policy_version"]

    alert.risk_factors = {
        **result["risk_factors"],
        "anomaly_evidence_available": (
            alert.is_anomaly is not None
        ),
        "confidence_available": (
            alert.confidence_score is not None
        ),
        "recommended_action": result["recommended_action"]
    }

    alert.occurrence_count = result["occurrence_count"]

    alert.asset_criticality = result["asset_criticality"]

    # Start the response deadline when a new alert
    # enters the operational alert queue.

    if (
        alert.status == AlertStatus.NEW
        and alert.response_due_at is None
    ):

        start_time = (
            alert.created_at
            or datetime.now(timezone.utc)
        )

        alert.response_due_at = (
            start_time
            + timedelta(
                minutes=result["response_minutes"]
            )
        )

    return result