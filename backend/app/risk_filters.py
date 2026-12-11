# ==========================================
# NETSHIELD AI - SECURITY RISK FILTERS
# ==========================================

from enum import Enum

from .models import SecurityAlert


# ==========================================
# RISK LEVEL OPTIONS
# ==========================================

class RiskLevel(str, Enum):

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ==========================================
# SECURITY PRIORITY OPTIONS
# ==========================================

class SecurityPriority(str, Enum):

    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


# ==========================================
# RISK ASSESSMENT STATUS
# ==========================================

class RiskAssessmentStatus(str, Enum):

    ASSESSED = "ASSESSED"
    UNASSESSED = "UNASSESSED"


# ==========================================
# BUILD RISK FILTER CONDITIONS
# ==========================================

def build_risk_filters(
    risk_level: RiskLevel | None = None,
    priority: SecurityPriority | None = None,
    min_risk_score: int | None = None,
    max_risk_score: int | None = None,
    assessment_status: RiskAssessmentStatus | None = None
):

    conditions = []

    # Validate minimum risk score

    if min_risk_score is not None:

        if not 0 <= min_risk_score <= 100:

            raise ValueError(
                "Minimum risk score must be between 0 and 100."
            )

        conditions.append(
            SecurityAlert.risk_score >= min_risk_score
        )

    # Validate maximum risk score

    if max_risk_score is not None:

        if not 0 <= max_risk_score <= 100:

            raise ValueError(
                "Maximum risk score must be between 0 and 100."
            )

        conditions.append(
            SecurityAlert.risk_score <= max_risk_score
        )

    # Validate risk score range

    if (
        min_risk_score is not None
        and max_risk_score is not None
        and min_risk_score > max_risk_score
    ):

        raise ValueError(
            "Minimum risk score cannot exceed maximum risk score."
        )

    # Filter by risk level

    if risk_level is not None:

        conditions.append(
            SecurityAlert.risk_level == risk_level.value
        )

    # Filter by security priority

    if priority is not None:

        conditions.append(
            SecurityAlert.priority == priority.value
        )

    # Filter by assessment status

    if assessment_status == RiskAssessmentStatus.ASSESSED:

        conditions.append(
            SecurityAlert.risk_score.is_not(None)
        )

    elif assessment_status == RiskAssessmentStatus.UNASSESSED:

        conditions.append(
            SecurityAlert.risk_score.is_(None)
        )

    return conditions