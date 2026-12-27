from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AnomalyDetection,
    IntrusionPrediction,
    MLModel,
    ModelMetric,
    NetworkFlow,
    User,
)
from app.schemas.detection import AnomalyAnalyzeRequest
from app.schemas.milestone3 import PredictRequest
from app.services.anomaly_service import (
    detect_and_store_anomaly,
    format_anomaly_row,
    get_anomaly_detector,
    get_anomaly_summary,
    sync_ml_metrics_to_db,
)
from app.services.intrusion_service import (
    format_prediction_row,
    get_intrusion_predictor,
    predict_and_store_intrusion,
)
from app.services.ws_manager import ws_manager
from app.utils.permissions import admin_or_analyst, any_authenticated_role

router = APIRouter(
    prefix="/api/detection",
    tags=["Anomaly Detection & Intrusion Prediction"],
)


def _enrich_flow_features(
    features: dict,
    dst_port: int,
    duration_ms: float,
    packet_count: int,
    byte_count: int,
) -> dict:
    enriched = dict(features)
    enriched.setdefault("Destination Port", dst_port)
    enriched.setdefault("Flow Duration", max(duration_ms * 1000.0, 1.0))
    enriched.setdefault("Total Fwd Packets", packet_count)
    enriched.setdefault("Total Backward Packets", 0)
    enriched.setdefault("Total Length of Fwd Packets", byte_count)
    enriched.setdefault("Total Length of Bwd Packets", 0)
    dur_s = max(duration_ms / 1000.0, 0.001)
    enriched.setdefault("Flow Bytes/s", byte_count / dur_s)
    enriched.setdefault("Flow Packets/s", packet_count / dur_s)
    enriched.setdefault("Average Packet Size", byte_count / max(1, packet_count))
    return enriched


@router.get("/anomalies")
def list_anomalies(
    mode: Optional[str] = Query(default=None, pattern="^(LIVE|DEMO|ALL)$"),
    classification: Optional[str] = Query(default=None, pattern="^(NORMAL|SUSPICIOUS|ANOMALOUS)$"),
    severity: Optional[str] = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$"),
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    q = db.query(AnomalyDetection).join(NetworkFlow)
    if mode and mode != "ALL":
        q = q.filter(AnomalyDetection.mode == mode)
    if classification:
        q = q.filter(AnomalyDetection.classification == classification)
    if severity:
        q = q.filter(AnomalyDetection.severity == severity)

    rows = (
        q.order_by(desc(AnomalyDetection.detected_at), desc(AnomalyDetection.id))
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [format_anomaly_row(r) for r in rows]


@router.get("/anomalies/summary")
def anomalies_summary(
    mode: Optional[str] = Query(default=None, pattern="^(LIVE|DEMO|ALL)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    effective_mode = None if mode == "ALL" else mode
    return get_anomaly_summary(db, mode=effective_mode)


@router.post("/analyze")
def analyze_single_flow(
    data: AnomalyAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    """Run Anomaly Detection Engine (Isolation Forest + Behavioral Rules) on flow parameters."""
    features = _enrich_flow_features(
        data.features, data.dst_port, data.duration_ms, data.packet_count, data.byte_count
    )

    if not data.persist:
        detector = get_anomaly_detector()
        return detector.analyze_flow(features)

    flow_row = NetworkFlow(
        sensor_id="manual-anomaly-scan",
        interface_name="ManualScan",
        mode=data.mode,
        is_simulated=(data.mode == "DEMO"),
        source_ip=data.source_ip,
        dest_ip=data.dest_ip,
        src_port=data.src_port,
        dst_port=data.dst_port,
        protocol=data.protocol,
        packet_count=data.packet_count,
        byte_count=data.byte_count,
        duration_ms=data.duration_ms,
        flow_features=features,
    )
    db.add(flow_row)
    db.flush()

    det = detect_and_store_anomaly(db, flow_row, features, use_full_features=False)
    db.commit()
    formatted = format_anomaly_row(det, flow_row)
    if det.classification != "NORMAL":
        ws_manager.broadcast_sync("anomaly_detected", formatted)
    return formatted


@router.post("/predict")
def predict_intrusion(
    data: PredictRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    """Module 4: Predict attack category, threat severity, confidence & risk score."""
    features = _enrich_flow_features(
        data.features, data.dst_port, data.duration_ms, data.packet_count, data.byte_count
    )

    if not data.persist:
        predictor = get_intrusion_predictor()
        return predictor.predict_flow(features, use_full_features=len(features) >= 60)

    flow_row = NetworkFlow(
        sensor_id="manual-intrusion-predict",
        interface_name="ManualPredict",
        mode=data.mode,
        is_simulated=(data.mode == "DEMO"),
        source_ip=data.source_ip,
        dest_ip=data.dest_ip,
        src_port=data.src_port,
        dst_port=data.dst_port,
        protocol=data.protocol,
        packet_count=data.packet_count,
        byte_count=data.byte_count,
        duration_ms=data.duration_ms,
        flow_features=features,
    )
    db.add(flow_row)
    db.flush()

    det = detect_and_store_anomaly(db, flow_row, features, use_full_features=len(features) >= 60)
    pred_row, alert_row, raw_res = predict_and_store_intrusion(
        db,
        flow_row,
        features,
        anomaly_record=det,
        use_full_features=len(features) >= 60,
        create_alert=data.create_alert_on_attack,
    )
    db.commit()

    out = format_prediction_row(pred_row, flow_row, indicators=raw_res.get("indicators"))
    out["alert_id"] = alert_row.id if alert_row else None
    out["model_used"] = raw_res.get("model_used")
    return out


@router.get("/predictions")
def list_predictions(
    attack_category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$"),
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    q = db.query(IntrusionPrediction).join(NetworkFlow)
    if attack_category and attack_category != "ALL":
        q = q.filter(IntrusionPrediction.attack_category == attack_category)
    if severity:
        q = q.filter(IntrusionPrediction.threat_severity == severity)
    rows = (
        q.order_by(desc(IntrusionPrediction.predicted_at), desc(IntrusionPrediction.id))
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [format_prediction_row(r) for r in rows]


@router.get("/history")
def detection_history(
    limit: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    rows = (
        db.query(AnomalyDetection)
        .order_by(desc(AnomalyDetection.detected_at), desc(AnomalyDetection.id))
        .limit(limit)
        .all()
    )
    return [format_anomaly_row(r) for r in rows]


@router.get("/models/summary")
def get_ml_models_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    """Return actual evaluated ML metrics from CICIDS2017 training (never fabricated)."""
    report = sync_ml_metrics_to_db(db)
    models = db.query(MLModel).all()
    items = []
    for m in models:
        metric = db.query(ModelMetric).filter(ModelMetric.model_id == m.id).first()
        items.append(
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

    return {
        "trained": len(items) > 0,
        "dataset": report.get("dataset") if report else "CICIDS2017",
        "best_supervised_model": report.get("best_supervised_model") if report else None,
        "anomaly_detection_model": report.get("anomaly_detection_model") if report else None,
        "top_features": report.get("top_features", []) if report else [],
        "models": items,
    }
