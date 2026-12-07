"""Module 4 API: Threat prediction, probability, risk and forecasting."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_role
from app.models.role import Role
from app.services.module4_prediction import (
    build_intrusion_forecast,
    get_model_info,
    predict_attack,
)


router = APIRouter(
    prefix="/module4",
    tags=["Module 4 - Intrusion Prediction"],
)


def require_analyst_or_admin(
    role: Role = Depends(get_current_role),
) -> Role:
    if role.name not in {"Admin", "Analyst"}:
        raise HTTPException(
            status_code=403,
            detail="Module 4 access is restricted to Admin and Analyst.",
        )
    return role


class PredictionRequest(BaseModel):
    features: dict[str, Any]


class RiskRequest(BaseModel):
    features: dict[str, Any]
    anomaly_score: float = Field(default=0, ge=0, le=100)


def get_risk_category(score: float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Moderate"
    return "Low"


def get_risk_advisory(category: str) -> list[str]:
    if category == "Critical":
        return [
            "Review user credentials and privileged accounts.",
            "Inspect exposed services, endpoints and network access points.",
            "Verify patching status and investigate suspicious access patterns.",
            "Review network segmentation and sensitive data access.",
        ]

    if category == "High":
        return [
            "Investigate the predicted attack pattern.",
            "Review credentials and exposed services.",
            "Inspect unusual source and destination activity.",
        ]

    if category == "Moderate":
        return [
            "Continue monitoring the affected network activity.",
            "Review repeated connections and unusual traffic patterns.",
        ]

    return [
        "Continue routine network monitoring.",
        "Maintain normal security and patching practices.",
    ]


@router.get("/model-info")
def module4_model_info(
    _: Role = Depends(require_analyst_or_admin),
):
    try:
        return get_model_info()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Unable to load Module 4 model: {exc}",
        ) from exc


@router.post("/predict")
def threat_prediction(
    request: PredictionRequest,
    _: Role = Depends(require_analyst_or_admin),
):
    try:
        return predict_attack(request.features)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Prediction failed: {exc}",
        ) from exc


@router.post("/risk")
def calculate_risk(
    request: RiskRequest,
    _: Role = Depends(require_analyst_or_admin),
):
    try:
        prediction = predict_attack(request.features)
        forecast = build_intrusion_forecast(minutes=60)

        probability_score = prediction["attack_probability"]
        anomaly_score = request.anomaly_score
        recurrence_score = forecast["recurrence_score"]

        # Transparent engineering-weighted score, not a trained risk model.
        risk_score = (
            0.70 * probability_score
            + 0.20 * anomaly_score
            + 0.10 * recurrence_score
        )
        risk_score = round(min(100, max(0, risk_score)), 2)

        category = get_risk_category(risk_score)

        return {
            "risk_score": risk_score,
            "risk_category": category,
            "score_breakdown": {
                "attack_probability": probability_score,
                "anomaly_evidence": anomaly_score,
                "recurrence_score": recurrence_score,
            },
            "formula": (
                "Risk = (0.70 x Attack Probability) + "
                "(0.20 x Anomaly Evidence) + "
                "(0.10 x Recurrence Score)"
            ),
            "prediction": prediction,
            "forecast": forecast,
            "advisory": get_risk_advisory(category),
            "note": (
                "The weighted risk score is an engineering assessment. "
                "It is not a separately trained or calibrated risk model."
            ),
        }

    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Risk calculation failed: {exc}",
        ) from exc


@router.get("/forecast")
def intrusion_forecast(
    minutes: int = Query(default=60, ge=15, le=1440),
    _: Role = Depends(require_analyst_or_admin),
):
    if minutes not in {15, 30, 60, 1440}:
        raise HTTPException(
            status_code=422,
            detail="Minutes must be 15, 30, 60 or 1440.",
        )

    return build_intrusion_forecast(minutes=minutes)