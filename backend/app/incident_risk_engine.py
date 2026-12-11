# ==========================================
# NETSHIELD AI - INCIDENT RISK ENGINE
# ==========================================

INCIDENT_RISK_POLICY_VERSION = "1.0.0"


def assess_incident_risk(
    alert_risk_scores: list[int | None]
):

    assessed_scores = []

    for score in alert_risk_scores:

        if score is None:

            continue

        if (
            isinstance(score, bool)
            or not isinstance(score, int)
            or not 0 <= score <= 100
        ):

            raise ValueError(
                "Alert risk score must be an integer "
                "between 0 and 100."
            )

        assessed_scores.append(score)

    total_alerts = len(alert_risk_scores)

    assessed_alerts = len(assessed_scores)

    unassessed_alerts = total_alerts - assessed_alerts

    # ==========================================
    # NO ASSESSED ALERTS
    # ==========================================

    if not assessed_scores:

        return {
            "policy_version": INCIDENT_RISK_POLICY_VERSION,
            "risk_score": None,
            "risk_level": None,
            "priority": None,
            "response_minutes": None,
            "assessment_status": "UNASSESSED",
            "total_alerts": total_alerts,
            "assessed_alerts": assessed_alerts,
            "unassessed_alerts": unassessed_alerts,
            "requires_review": True,
            "recommended_action": (
                "Review incident evidence before "
                "assigning security risk."
            )
        }

    # ==========================================
    # HIGHEST LINKED ALERT RISK
    # ==========================================

    risk_score = max(assessed_scores)

    # ==========================================
    # INCIDENT RISK CLASSIFICATION
    # ==========================================

    if risk_score >= 75:

        risk_level = "CRITICAL"

        priority = "P1"

        response_minutes = 15

        recommended_action = (
            "Immediate SOC investigation and "
            "containment assessment."
        )

    elif risk_score >= 50:

        risk_level = "HIGH"

        priority = "P2"

        response_minutes = 60

        recommended_action = (
            "Prioritize incident investigation."
        )

    elif risk_score >= 25:

        risk_level = "MEDIUM"

        priority = "P3"

        response_minutes = 1440

        recommended_action = (
            "Investigate suspicious activity "
            "and monitor related threats."
        )

    else:

        risk_level = "LOW"

        priority = "P4"

        response_minutes = 4320

        recommended_action = (
            "Perform routine incident review."
        )

    assessment_status = (
        "PARTIALLY_ASSESSED"
        if unassessed_alerts > 0
        else "ASSESSED"
    )

    return {
        "policy_version": INCIDENT_RISK_POLICY_VERSION,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "priority": priority,
        "response_minutes": response_minutes,
        "assessment_status": assessment_status,
        "total_alerts": total_alerts,
        "assessed_alerts": assessed_alerts,
        "unassessed_alerts": unassessed_alerts,
        "requires_review": (
            risk_score >= 25
            or unassessed_alerts > 0
        ),
        "recommended_action": recommended_action
    }