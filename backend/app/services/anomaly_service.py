"""Anomaly Detection Service connecting ML Engine to PostgreSQL/SQLAlchemy."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, func
from sqlalchemy.orm import Session

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_engine.prediction.anomaly_detector import AnomalyDetector
from app.models import AnomalyDetection, MLModel, ModelMetric, NetworkFlow

EVAL_REPORT_PATH = Path(
    os.getenv("ML_EVALUATION_DIR", str(ROOT_DIR / "ml_engine" / "evaluation"))
) / "metrics_report.json"

_detector_singleton: Optional[AnomalyDetector] = None


def get_anomaly_detector() -> AnomalyDetector:
    global _detector_singleton
    if _detector_singleton is None:
        _detector_singleton = AnomalyDetector()
    return _detector_singleton


def detect_and_store_anomaly(
    db: Session,
    flow_record: NetworkFlow,
    features: Dict[str, Any],
    use_full_features: bool = False,
) -> AnomalyDetection:
    """Run anomaly detection on a persisted NetworkFlow and store AnomalyDetection."""
    detector = get_anomaly_detector()
    result = detector.analyze_flow(features, use_full_features=use_full_features)

    detection = AnomalyDetection(
        flow_id=flow_record.id,
        mode=flow_record.mode,
        is_simulated=flow_record.is_simulated,
        is_anomaly=result["is_anomaly"],
        classification=result["classification"],
        anomaly_score=result["anomaly_score"],
        raw_model_score=result["raw_model_score"],
        severity=result["severity"],
        anomaly_type=result["anomaly_type"],
        indicators=result["indicators"],
        explanation=result["explanation"],
        model_used=result["model_used"],
    )
    db.add(detection)
    db.flush()
    return detection


def format_anomaly_row(det: AnomalyDetection, flow: Optional[NetworkFlow] = None) -> Dict[str, Any]:
    f = flow or det.flow
    return {
        "id": det.id,
        "flow_id": det.flow_id,
        "mode": det.mode,
        "is_simulated": det.is_simulated,
        "is_anomaly": det.is_anomaly,
        "classification": det.classification,
        "anomaly_score": det.anomaly_score,
        "raw_model_score": det.raw_model_score,
        "severity": det.severity,
        "anomaly_type": det.anomaly_type,
        "indicators": det.indicators or [],
        "explanation": det.explanation,
        "model_used": det.model_used,
        "detected_at": det.detected_at.isoformat() if det.detected_at else None,
        "source_ip": f.source_ip if f else None,
        "dest_ip": f.dest_ip if f else None,
        "src_port": f.src_port if f else None,
        "dst_port": f.dst_port if f else None,
        "protocol": f.protocol if f else None,
        "ground_truth_label": f.ground_truth_label if f else None,
    }


def get_anomaly_summary(db: Session, mode: Optional[str] = None) -> Dict[str, Any]:
    """Compute Normal vs Suspicious vs Anomalous breakdown and indicator statistics."""
    q = db.query(AnomalyDetection)
    if mode and mode in ("LIVE", "DEMO"):
        q = q.filter(AnomalyDetection.mode == mode)

    total = q.count()
    classification_rows = (
        q.with_entities(AnomalyDetection.classification, func.count(AnomalyDetection.id))
        .group_by(AnomalyDetection.classification)
        .all()
    )
    classification_counts = {"NORMAL": 0, "SUSPICIOUS": 0, "ANOMALOUS": 0}
    for cls_name, cnt in classification_rows:
        classification_counts[cls_name] = int(cnt)

    severity_rows = (
        q.with_entities(AnomalyDetection.severity, func.count(AnomalyDetection.id))
        .group_by(AnomalyDetection.severity)
        .all()
    )
    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for sev, cnt in severity_rows:
        severity_counts[sev] = int(cnt)

    type_rows = (
        q.filter(AnomalyDetection.classification != "NORMAL")
        .with_entities(AnomalyDetection.anomaly_type, func.count(AnomalyDetection.id))
        .group_by(AnomalyDetection.anomaly_type)
        .order_by(desc(func.count(AnomalyDetection.id)))
        .limit(8)
        .all()
    )
    anomaly_types = [{"type": t, "count": int(c)} for t, c in type_rows]

    detector = get_anomaly_detector()
    return {
        "total_analyzed": total,
        "normal_count": classification_counts["NORMAL"],
        "suspicious_count": classification_counts["SUSPICIOUS"],
        "anomalous_count": classification_counts["ANOMALOUS"],
        "severity_distribution": severity_counts,
        "anomaly_types": anomaly_types,
        "model_loaded": detector.is_loaded,
        "active_anomaly_model": (
            "Isolation Forest (Live 28-Feature + Full 78-Feature)"
            if detector.is_loaded
            else "Behavioral Rules (Run ML training to activate Isolation Forest)"
        ),
    }


def sync_ml_metrics_to_db(db: Session) -> Optional[Dict[str, Any]]:
    """Load real evaluated metrics_report.json into ml_models and model_metrics tables."""
    if not EVAL_REPORT_PATH.exists():
        return None
    with open(EVAL_REPORT_PATH, "r", encoding="utf-8") as f:
        report = json.load(f)

    top_features = report.get("top_features", [])
    for item in report.get("models", []):
        name = item["model_name"]
        model_row = db.query(MLModel).filter(MLModel.model_name == name).first()
        if not model_row:
            model_row = MLModel(
                model_name=name,
                model_type=item["model_type"],
                version="1.0.0",
                artifact_path=str(ROOT_DIR / "ml_engine" / "models"),
                status="TRAINED",
                is_active=(name in {report.get("best_supervised_model"), report.get("anomaly_detection_model")}),
            )
            db.add(model_row)
            db.flush()

        existing_metric = db.query(ModelMetric).filter(ModelMetric.model_id == model_row.id).first()
        if not existing_metric:
            db.add(
                ModelMetric(
                    model_id=model_row.id,
                    accuracy=item["accuracy"],
                    precision=item["precision"],
                    recall=item["recall"],
                    f1_score=item["f1_score"],
                    roc_auc=item.get("roc_auc"),
                    false_positive_rate=item["false_positive_rate"],
                    detection_rate=item["detection_rate"],
                    confusion_matrix=item.get("confusion_matrix"),
                    feature_importance=top_features if name == "Random Forest" else None,
                    notes=item.get("notes"),
                )
            )
    db.commit()
    return report
