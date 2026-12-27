import json
import os
import threading
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, MLModel, ModelMetric, PredictionHistory, User
from app.schemas.milestone3 import ModelTrainRequest
from app.services.anomaly_service import get_anomaly_detector, sync_ml_metrics_to_db
from app.services.intrusion_service import get_intrusion_predictor
from app.utils.permissions import admin_only, any_authenticated_role

ROOT_DIR = Path(__file__).resolve().parents[3]
EVAL_REPORT_PATH = Path(
    os.getenv("ML_EVALUATION_DIR", str(ROOT_DIR / "ml_engine" / "evaluation"))
) / "metrics_report.json"
PREPROC_SUMMARY_PATH = ROOT_DIR / "ml_engine" / "data" / "processed" / "preprocessing_summary.json"

router = APIRouter(
    prefix="/api/models",
    tags=["AI Models & Evaluation"],
)

_training_state = {
    "in_progress": False,
    "last_status": "IDLE",
    "last_error": None,
}


def _background_train_job() -> None:
    try:
        from ml_engine.training.train_models import train_and_evaluate

        _training_state["in_progress"] = True
        _training_state["last_status"] = "TRAINING"
        _training_state["last_error"] = None
        train_and_evaluate()
        get_anomaly_detector().reload()
        get_intrusion_predictor().reload()
        _training_state["last_status"] = "COMPLETED"
    except Exception as exc:
        _training_state["last_status"] = "FAILED"
        _training_state["last_error"] = str(exc)
    finally:
        _training_state["in_progress"] = False


@router.get("")
def list_models(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    sync_ml_metrics_to_db(db)
    rows = db.query(MLModel).all()
    return {
        "training_state": _training_state,
        "models": [
            {
                "id": m.id,
                "model_name": m.model_name,
                "model_type": m.model_type,
                "version": m.version,
                "status": m.status,
                "is_active": m.is_active,
                "trained_at": m.trained_at.isoformat() if m.trained_at else None,
            }
            for m in rows
        ],
    }


@router.get("/metrics")
def get_models_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    report = sync_ml_metrics_to_db(db)
    preproc = None
    if PREPROC_SUMMARY_PATH.exists():
        with open(PREPROC_SUMMARY_PATH, "r", encoding="utf-8") as f:
            preproc = json.load(f)

    models_out = []
    for m in db.query(MLModel).all():
        metric = db.query(ModelMetric).filter(ModelMetric.model_id == m.id).first()
        models_out.append(
            {
                "id": m.id,
                "model_name": m.model_name,
                "model_type": m.model_type,
                "version": m.version,
                "status": m.status,
                "is_active": m.is_active,
                "metrics": (
                    {
                        "accuracy": metric.accuracy,
                        "precision": metric.precision,
                        "recall": metric.recall,
                        "f1_score": metric.f1_score,
                        "roc_auc": metric.roc_auc,
                        "false_positive_rate": metric.false_positive_rate,
                        "detection_rate": metric.detection_rate,
                        "confusion_matrix": metric.confusion_matrix,
                        "feature_importance": metric.feature_importance,
                        "notes": metric.notes,
                    }
                    if metric
                    else None
                ),
            }
        )

    recent_history = (
        db.query(PredictionHistory)
        .order_by(desc(PredictionHistory.timestamp), desc(PredictionHistory.id))
        .limit(30)
        .all()
    )

    return {
        "training_state": _training_state,
        "dataset_summary": preproc,
        "report": report,
        "models": models_out,
        "prediction_history": [
            {
                "id": h.id,
                "flow_id": h.flow_id,
                "predicted_class": h.predicted_class,
                "attack_category": h.attack_category,
                "threat_severity": h.threat_severity,
                "risk_score": h.risk_score,
                "confidence_score": h.confidence_score,
                "timestamp": h.timestamp.isoformat() if h.timestamp else None,
            }
            for h in recent_history
        ],
    }


@router.post("/train")
def trigger_model_training(
    data: ModelTrainRequest,
    db: Session = Depends(get_db),
    current_admin: User = Depends(admin_only),
):
    if not data.confirm_retrain:
        raise HTTPException(status_code=400, detail="confirm_retrain must be true")
    if _training_state["in_progress"]:
        raise HTTPException(status_code=409, detail="Model training already in progress")

    processed_npz = ROOT_DIR / "ml_engine" / "data" / "processed" / "dataset_splits.npz"
    if not processed_npz.exists():
        raise HTTPException(
            status_code=400,
            detail="Preprocessed dataset_splits.npz not found. Run CICIDS2017 preprocessing first.",
        )

    t = threading.Thread(target=_background_train_job, daemon=True)
    t.start()

    db.add(
        AuditLog(
            actor_user_id=current_admin.id,
            action="ML_MODEL_TRAINING_STARTED",
            target_type="ML_MODEL",
            status="SUCCESS",
        )
    )
    db.commit()
    return {"message": "Authorized ML model training started in background.", "training_state": _training_state}
