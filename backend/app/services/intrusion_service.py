"""Intrusion Prediction, Risk Scoring & Automated Alert Generation Service."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_engine.prediction.intrusion_predictor import IntrusionPredictor
from app.models import (
    AnomalyDetection,
    IntrusionPrediction,
    MLModel,
    NetworkFlow,
    PredictionHistory,
    SecurityAlert,
)
from app.services.ws_manager import ws_manager

_predictor_singleton: Optional[IntrusionPredictor] = None


def get_intrusion_predictor() -> IntrusionPredictor:
    global _predictor_singleton
    if _predictor_singleton is None:
        _predictor_singleton = IntrusionPredictor()
    return _predictor_singleton


def predict_and_store_intrusion(
    db: Session,
    flow_record: NetworkFlow,
    features: Dict[str, Any],
    anomaly_record: Optional[AnomalyDetection] = None,
    use_full_features: bool = False,
    create_alert: bool = True,
) -> tuple[IntrusionPrediction, Optional[SecurityAlert], Dict[str, Any]]:
    """Run ML intrusion prediction, store prediction + history, and auto-create SecurityAlert if flagged."""
    predictor = get_intrusion_predictor()
    res = predictor.predict_flow(features, use_full_features=use_full_features)

    pred_row = IntrusionPrediction(
        flow_id=flow_record.id,
        predicted_class=res["predicted_class"],
        attack_category=res["attack_category"],
        threat_severity=res["threat_severity"],
        risk_score=res["risk_score"],
        confidence_score=res["confidence_score"],
        explanation=res["explanation"],
    )
    db.add(pred_row)
    db.flush()

    model_row = (
        db.query(MLModel).filter(MLModel.model_name == "XGBoost").first()
        or db.query(MLModel).first()
    )
    db.add(
        PredictionHistory(
            model_id=model_row.id if model_row else None,
            flow_id=flow_record.id,
            predicted_class=res["predicted_class"],
            attack_category=res["attack_category"],
            threat_severity=res["threat_severity"],
            risk_score=res["risk_score"],
            confidence_score=res["confidence_score"],
        )
    )

    alert_row: Optional[SecurityAlert] = None
    should_alert = create_alert and (
        res["predicted_class"] == "ATTACK"
        or res["risk_score"] >= 45.0
        or (anomaly_record is not None and anomaly_record.classification == "ANOMALOUS")
    )

    if should_alert:
        effective_sev = res["threat_severity"]
        effective_score = res["risk_score"]
        if anomaly_record and anomaly_record.anomaly_score > effective_score:
            effective_score = anomaly_record.anomaly_score
            effective_sev = anomaly_record.severity

        category = (
            res["attack_category"]
            if res["attack_category"] != "BENIGN"
            else (anomaly_record.anomaly_type if anomaly_record else "ANOMALOUS_TRAFFIC")
        )
        alert_row = SecurityAlert(
            anomaly_id=anomaly_record.id if anomaly_record else None,
            prediction_id=pred_row.id,
            attack_category=category,
            source_ip=flow_record.source_ip,
            dest_ip=flow_record.dest_ip,
            src_port=flow_record.src_port,
            dst_port=flow_record.dst_port,
            protocol=flow_record.protocol,
            severity=effective_sev,
            risk_score=round(float(effective_score), 2),
            explanation=res["explanation"],
            status="NEW",
        )
        db.add(alert_row)
        db.flush()

        if effective_sev in ("HIGH", "CRITICAL"):
            ws_manager.broadcast_sync(
                "critical_alert",
                {
                    "id": alert_row.id,
                    "attack_category": alert_row.attack_category,
                    "source_ip": alert_row.source_ip,
                    "dest_ip": alert_row.dest_ip,
                    "dst_port": alert_row.dst_port,
                    "protocol": alert_row.protocol,
                    "severity": alert_row.severity,
                    "risk_score": alert_row.risk_score,
                    "explanation": alert_row.explanation,
                },
            )

    return pred_row, alert_row, res


def format_prediction_row(
    pred: IntrusionPrediction, flow: Optional[NetworkFlow] = None, indicators: Optional[list] = None
) -> Dict[str, Any]:
    f = flow or pred.flow
    return {
        "id": pred.id,
        "flow_id": pred.flow_id,
        "predicted_class": pred.predicted_class,
        "attack_category": pred.attack_category,
        "threat_severity": pred.threat_severity,
        "risk_score": pred.risk_score,
        "confidence_score": pred.confidence_score,
        "explanation": pred.explanation,
        "indicators": indicators or [],
        "predicted_at": pred.predicted_at.isoformat() if pred.predicted_at else None,
        "source_ip": f.source_ip if f else None,
        "dest_ip": f.dest_ip if f else None,
        "src_port": f.src_port if f else None,
        "dst_port": f.dst_port if f else None,
        "protocol": f.protocol if f else None,
        "mode": f.mode if f else None,
        "is_simulated": f.is_simulated if f else None,
        "ground_truth_label": f.ground_truth_label if f else None,
    }
