
"""AI Detection Module 7 API routes."""

from fastapi import APIRouter, Depends, HTTPException

from app.dependencies import require_roles
from app.ai_detection.service import (
    model_info,
    state,
    start_training as launch_training,
    training_history,
)

router = APIRouter(
    prefix="/ai-detection",
    tags=["AI Detection Module 7"],
)

view_access = require_roles(
    "administrator",
    "security_analyst",
    "team_lead",
)

train_access = require_roles("administrator")


@router.get("/overview")
def overview(user=Depends(view_access)):
    """Return current training state, deployment and latest metrics."""
    return model_info()


@router.get("/status")
def training_status(user=Depends(view_access)):
    """Return the latest live training progress."""
    return state()


@router.get("/history")
def get_training_history(user=Depends(view_access)):
    """Return previous training runs."""
    return {
        "count": len(training_history()),
        "history": training_history(),
    }


@router.post("/train", status_code=202)
def start_training(user=Depends(train_access)):
    """Start a new model training run."""
    try:
        result = launch_training()

        return {
            "status": "started",
            "run_id": result.get("run_id"),
            "message": "Training started using the existing CIC dataset.",
            "progress": result.get("progress", 0),
            "stage": result.get("stage"),
        }

    except RuntimeError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Could not start model training: {str(exc)}",
        )
