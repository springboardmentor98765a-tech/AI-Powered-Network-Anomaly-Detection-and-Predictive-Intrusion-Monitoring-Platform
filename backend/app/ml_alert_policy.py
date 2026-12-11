# ==========================================
# NETSHIELD AI - AUTOMATED ML ALERT POLICY
# ==========================================

from .risk_engine import assess_risk


ML_ALERT_POLICY_VERSION = "1.0.0"


def evaluate_ml_alert(
    prediction: dict,
    occurrence_count: int = 1,
    asset_criticality: str = "UNKNOWN"
):

    classifier = prediction["random_forest"]

    anomaly_detector = prediction["isolation_forest"]

    assessment = prediction["assessment"]

    attack_type = classifier["predicted_class"]

    confidence = classifier["confidence"]

    is_anomaly = anomaly_detector["is_anomaly"]

    classification = assessment["classification"]

    if not isinstance(is_anomaly, bool):

        raise ValueError(
            "Invalid anomaly detection result."
        )

    risk = assess_risk(
        attack_type=attack_type,
        confidence=confidence,
        is_anomaly=is_anomaly,
        occurrence_count=occurrence_count,
        asset_criticality=asset_criticality
    )

    # Normal traffic should not generate alerts.

    should_generate_alert = (
        attack_type.strip().lower() != "benign"
        or is_anomaly
        or assessment.get("requires_review") is True
    )

    if not should_generate_alert:

        reason = "Normal network traffic."

    elif attack_type.strip().lower() != "benign":

        reason = "Potential known attack detected by ML."

    elif is_anomaly:

        reason = "Suspicious network anomaly detected."

    else:

        reason = "ML assessment requires analyst review."

    return {
        "alert_policy_version": ML_ALERT_POLICY_VERSION,

        "should_generate_alert": should_generate_alert,

        "attack_type": attack_type,

        "classification": classification,

        "confidence": confidence,

        "is_anomaly": is_anomaly,

        "risk_score": risk["risk_score"],

        "risk_level": risk["risk_level"],

        "priority": risk["priority"],

        "response_minutes": risk["response_minutes"],

        "risk_policy_version": risk["policy_version"],

        "risk_factors": risk["risk_factors"],

        "reason": reason,

        "requires_review": should_generate_alert
    }