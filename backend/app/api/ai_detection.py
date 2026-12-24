import math
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models import AuditLog, User
from app.services.ai_detection import (
    WINDOW_OPTIONS,
    build_ai_detection_analysis,
    classify_single_flow,
    get_h5_artifact_info,
    get_model_status,
    train_and_compare_models,
)

router = APIRouter(prefix="/ai-detection", tags=["AI Detection"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")


def _sanitise(obj):
    """Recursively replace nan/inf/-inf floats with None so JSON serialisation never fails."""
    if isinstance(obj, float):
        return None if (math.isnan(obj) or math.isinf(obj)) else obj
    if isinstance(obj, dict):
        return {k: _sanitise(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitise(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_sanitise(v) for v in obj)
    return obj


class FlowClassificationRequest(BaseModel):
    features: dict[str, float] = Field(default_factory=dict)


@router.get("/status")
def ai_detection_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return _sanitise(get_model_status())


@router.get("/artifact/info")
def artifact_info(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_h5_artifact_info()


@router.post("/train")
def train_ai_detection(
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Administrator")),
):
    try:
        metadata = train_and_compare_models()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    db.add(
        AuditLog(
            actor_user_id=actor.id,
            action="AI_DETECTION_MODEL_TRAINED",
            target_type="AIDetectionModel",
            target_id="module7-ai-detection-h5",
            status="SUCCESS",
            details={
                "used_datasets": metadata.get("used_datasets"),
                "sample_rows_used": metadata.get("sample_rows_used"),
                "winning_algorithm": metadata.get("winning_algorithm"),
                "winning_accuracy": (metadata.get("winning_metrics") or {}).get("accuracy"),
                "winning_f1": (metadata.get("winning_metrics") or {}).get("f1_score"),
                "winning_recall": (metadata.get("winning_metrics") or {}).get("recall"),
                "artifact": (metadata.get("artifact") or {}).get("file_name"),
            },
        )
    )
    db.commit()
    return _sanitise(metadata)


@router.post("/classify-flow")
def classify_flow_endpoint(
    payload: FlowClassificationRequest,
    actor: User = Depends(require_roles(*VIEW_ROLES)),
):
    try:
        return _sanitise(classify_single_flow(payload.features))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/analysis")
def ai_detection_analysis(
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
        return _sanitise(build_ai_detection_analysis(db, window_minutes))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
