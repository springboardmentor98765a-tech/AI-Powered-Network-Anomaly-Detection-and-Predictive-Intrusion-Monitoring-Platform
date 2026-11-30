from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models import AuditLog, User
from app.services.intrusion_prediction import (
    WINDOW_OPTIONS,
    build_prediction_analysis,
    get_dataset_status,
    get_model_status,
    train_model,
)


router = APIRouter(prefix="/intrusion-prediction", tags=["Intrusion Prediction"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")


@router.get("/dataset/status")
def dataset_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_dataset_status()


@router.get("/model/status")
def model_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_model_status()


@router.post("/model/train")
def train_intrusion_model(
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Administrator")),
):
    try:
        metadata = train_model()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    db.add(AuditLog(
        actor_user_id=actor.id,
        action="INTRUSION_PREDICTION_MODEL_TRAINED",
        target_type="IntrusionPredictionModel",
        target_id="module4-binary-attack-model",
        status="SUCCESS",
        details={
            "dataset_name": metadata.get("dataset_name"),
            "sample_rows_used": metadata.get("sample_rows_used"),
            "metrics": metadata.get("metrics"),
            "algorithm": metadata.get("algorithm"),
        },
    ))
    db.commit()
    return metadata


@router.get("/analysis")
def prediction_analysis(
    window_minutes: int = Query(default=60),
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles(*VIEW_ROLES)),
):
    if window_minutes not in WINDOW_OPTIONS:
        raise HTTPException(
            status_code=422,
            detail=f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.",
        )
    try:
        return build_prediction_analysis(db, window_minutes)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
