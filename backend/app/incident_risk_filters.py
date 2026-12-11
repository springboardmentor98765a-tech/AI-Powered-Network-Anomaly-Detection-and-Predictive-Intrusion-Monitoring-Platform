from fastapi import HTTPException

from .models import SecurityIncident

from .risk_filters import (
    RiskLevel,
    SecurityPriority,
    RiskAssessmentStatus
)


def build_incident_risk_filters(
    risk_level: RiskLevel | None = None,
    priority: SecurityPriority | None = None,
    min_risk_score: int | None = None,
    max_risk_score: int | None = None,
    assessment_status: RiskAssessmentStatus | None = None
):

    filters = []

    # Validate risk score boundaries.

    for score in (min_risk_score, max_risk_score):

        if score is not None and not 0 <= score <= 100:

            raise HTTPException(
                status_code=422,
                detail="Risk score must be between 0 and 100."
            )

    if (
        min_risk_score is not None
        and max_risk_score is not None
        and min_risk_score > max_risk_score
    ):

        raise HTTPException(
            status_code=422,
            detail=(
                "Minimum risk score cannot exceed "
                "maximum risk score."
            )
        )

    # Risk category filter.

    if risk_level is not None:

        filters.append(
            SecurityIncident.risk_level == risk_level.value
        )

    # Security priority filter.

    if priority is not None:

        filters.append(
            SecurityIncident.priority == priority.value
        )

    # Minimum risk score.

    if min_risk_score is not None:

        filters.append(
            SecurityIncident.risk_score >= min_risk_score
        )

    # Maximum risk score.

    if max_risk_score is not None:

        filters.append(
            SecurityIncident.risk_score <= max_risk_score
        )

    # Assessment status.

    if assessment_status == RiskAssessmentStatus.ASSESSED:

        filters.append(
            SecurityIncident.risk_score.is_not(None)
        )

    elif assessment_status == RiskAssessmentStatus.UNASSESSED:

        filters.append(
            SecurityIncident.risk_score.is_(None)
        )

    return filters