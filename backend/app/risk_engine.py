# ==========================================
# NETSHIELD AI - RISK ASSESSMENT ENGINE
# ==========================================

import math


RISK_POLICY_VERSION = "1.0.0"


# ==========================================
# BASE THREAT SCORES
# ==========================================

THREAT_BASE_SCORES = {
    "ftp-bruteforce": 50,
    "ssh-bruteforce": 50,
    "brute-force": 50,
    "portscan": 35,
    "dos": 65,
    "ddos": 70,
    "bot": 65,
    "infiltration": 75,
    "web attack": 60,
    "suspicious": 25,
    "unknown": 25,
    "benign": 0
}


# ==========================================
# SECURITY PRIORITY POLICY
# ==========================================

PRIORITY_POLICY = {
    "LOW": {
        "priority": "P4",
        "response_minutes": 4320,
        "recommended_action": "Monitor activity."
    },
    "MEDIUM": {
        "priority": "P3",
        "response_minutes": 1440,
        "recommended_action": "Schedule analyst review."
    },
    "HIGH": {
        "priority": "P2",
        "response_minutes": 60,
        "recommended_action": "Prioritize investigation."
    },
    "CRITICAL": {
        "priority": "P1",
        "response_minutes": 15,
        "recommended_action": "Investigate and escalate immediately."
    }
}


# ==========================================
# RISK CLASSIFICATION
# ==========================================

def categorize_risk(score: int):

    if score >= 75:
        return "CRITICAL"

    if score >= 50:
        return "HIGH"

    if score >= 25:
        return "MEDIUM"

    return "LOW"


# ==========================================
# CALCULATE SECURITY RISK
# ==========================================

def assess_risk(
    attack_type: str,
    confidence: float | None = None,
    is_anomaly: bool = False,
    occurrence_count: int = 1,
    asset_criticality: str = "UNKNOWN"
):

    if confidence is not None:

        if (
            not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            raise ValueError(
                "Confidence must be between 0 and 1."
            )

    if occurrence_count < 1:
        raise ValueError(
            "Occurrence count must be at least 1."
        )

    normalized_type = attack_type.strip().lower()

    if not normalized_type:
        raise ValueError(
            "Attack type is required."
        )

    asset = asset_criticality.strip().upper()

    asset_weights = {
        "UNKNOWN": 0,
        "LOW": 0,
        "MEDIUM": 5,
        "HIGH": 10,
        "CRITICAL": 15
    }

    if asset not in asset_weights:
        raise ValueError(
            "Invalid asset criticality."
        )

    score = THREAT_BASE_SCORES.get(
        normalized_type,
        THREAT_BASE_SCORES["unknown"]
    )

    factors = {
        "base_threat_score": score,
        "confidence_contribution": 0,
        "anomaly_contribution": 0,
        "recurrence_contribution": 0,
        "asset_contribution": 0
    }

    # Normal traffic without anomaly evidence
    if normalized_type == "benign" and not is_anomaly:

        score = 0

    else:

        # Model confidence contribution
        if (
            confidence is not None
            and normalized_type != "benign"
        ):

            confidence_score = round(
                confidence * 10
            )

            score += confidence_score

            factors["confidence_contribution"] = (
                confidence_score
            )

        # Anomaly detection contribution
        if is_anomaly:

            anomaly_score = (
                25
                if normalized_type == "benign"
                else 10
            )

            score += anomaly_score

            factors["anomaly_contribution"] = (
                anomaly_score
            )

        # Repeated threat contribution
        recurrence_score = min(
            (occurrence_count - 1) * 2,
            15
        )

        score += recurrence_score

        factors["recurrence_contribution"] = (
            recurrence_score
        )

        # Asset criticality contribution
        asset_score = asset_weights[asset]

        score += asset_score

        factors["asset_contribution"] = asset_score

    score = max(0, min(100, score))

    risk_level = categorize_risk(score)

    policy = PRIORITY_POLICY[risk_level]

    return {
        "policy_version": RISK_POLICY_VERSION,
        "attack_type": attack_type,
        "risk_score": score,
        "risk_level": risk_level,
        "priority": policy["priority"],
        "response_minutes": policy["response_minutes"],
        "recommended_action": policy[
            "recommended_action"
        ],
        "confidence": confidence,
        "is_anomaly": is_anomaly,
        "occurrence_count": occurrence_count,
        "asset_criticality": asset,
        "requires_review": (
            score >= 25
        ),
        "risk_factors": factors
    }