from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AnomalyDetection,
    Incident,
    IntrusionPrediction,
    MLModel,
    ModelMetric,
    NetworkFlow,
    PacketStatistic,
    SecurityAlert,
    User,
)
from app.services.anomaly_service import sync_ml_metrics_to_db
from app.utils.permissions import any_authenticated_role

router = APIRouter(
    prefix="/api/analytics",
    tags=["Cybersecurity Analytics"],
)


def _parse_date(val: Optional[str], field: str) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(val)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid {field} format (use ISO-8601)")


@router.get("/overview")
def analytics_overview(
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    attack_category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    dt_from = _parse_date(date_from, "date_from")
    dt_to = _parse_date(date_to, "date_to")

    sync_ml_metrics_to_db(db)

    stat_q = db.query(PacketStatistic)
    flow_q = db.query(NetworkFlow)
    anom_q = db.query(AnomalyDetection)
    pred_q = db.query(IntrusionPrediction)
    alert_q = db.query(SecurityAlert)

    if dt_from:
        stat_q = stat_q.filter(PacketStatistic.recorded_at >= dt_from)
        flow_q = flow_q.filter(NetworkFlow.captured_at >= dt_from)
        anom_q = anom_q.filter(AnomalyDetection.detected_at >= dt_from)
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at >= dt_from)
        alert_q = alert_q.filter(SecurityAlert.created_at >= dt_from)
    if dt_to:
        stat_q = stat_q.filter(PacketStatistic.recorded_at <= dt_to)
        flow_q = flow_q.filter(NetworkFlow.captured_at <= dt_to)
        anom_q = anom_q.filter(AnomalyDetection.detected_at <= dt_to)
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at <= dt_to)
        alert_q = alert_q.filter(SecurityAlert.created_at <= dt_to)

    if attack_category and attack_category != "ALL":
        pred_q = pred_q.filter(IntrusionPrediction.attack_category == attack_category)
        alert_q = alert_q.filter(SecurityAlert.attack_category == attack_category)

    total_packets = int(
        stat_q.with_entities(func.coalesce(func.sum(PacketStatistic.total_packets), 0)).scalar() or 0
    )
    total_flows = flow_q.count()
    total_attacks = pred_q.filter(IntrusionPrediction.predicted_class == "ATTACK").count()
    total_preds = pred_q.count()
    benign_preds = pred_q.filter(IntrusionPrediction.predicted_class == "BENIGN").count()
    benign_pct = round((benign_preds / total_preds) * 100.0, 2) if total_preds > 0 else 100.0

    anomaly_count = anom_q.filter(AnomalyDetection.classification != "NORMAL").count()
    critical_alerts = alert_q.filter(SecurityAlert.severity == "CRITICAL").count()
    active_incidents = db.query(Incident).filter(Incident.status.in_(["NEW", "INVESTIGATING"])).count()

    # Best evaluated supervised model accuracy
    best_model = db.query(MLModel).filter(MLModel.model_type == "supervised_binary", MLModel.is_active == True).first()
    if not best_model:
        best_model = db.query(MLModel).filter(MLModel.model_type == "supervised_binary").first()
    best_metric = (
        db.query(ModelMetric).filter(ModelMetric.model_id == best_model.id).first()
        if best_model
        else None
    )

    return {
        "total_packets_analyzed": total_packets,
        "total_network_flows": total_flows,
        "total_attacks_detected": total_attacks,
        "benign_traffic_percentage": benign_pct,
        "anomaly_detection_count": anomaly_count,
        "critical_alerts": critical_alerts,
        "active_incidents": active_incidents,
        "model_detection_accuracy": (
            round(best_metric.accuracy * 100.0, 2) if best_metric else None
        ),
        "best_model_name": best_model.model_name if best_model else None,
    }


@router.get("/traffic")
def analytics_traffic(
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    dt_from = _parse_date(date_from, "date_from")
    dt_to = _parse_date(date_to, "date_to")

    stat_q = db.query(PacketStatistic)
    pred_q = db.query(IntrusionPrediction)
    if dt_from:
        stat_q = stat_q.filter(PacketStatistic.recorded_at >= dt_from)
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at >= dt_from)
    if dt_to:
        stat_q = stat_q.filter(PacketStatistic.recorded_at <= dt_to)
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at <= dt_to)

    stats_rows = stat_q.order_by(desc(PacketStatistic.recorded_at)).limit(30).all()
    over_time = [
        {
            "time": s.recorded_at.strftime("%H:%M:%S") if s.recorded_at else "",
            "total_packets": s.total_packets,
            "incoming": s.incoming_packets,
            "outgoing": s.outgoing_packets,
            "anomalies": s.detected_attacks,
        }
        for s in reversed(stats_rows)
    ]

    benign_cnt = pred_q.filter(IntrusionPrediction.predicted_class == "BENIGN").count()
    malicious_cnt = pred_q.filter(IntrusionPrediction.predicted_class == "ATTACK").count()

    return {
        "traffic_over_time": over_time,
        "benign_vs_malicious": [
            {"name": "Benign", "value": benign_cnt},
            {"name": "Malicious / Attack", "value": malicious_cnt},
        ],
    }


@router.get("/attacks")
def analytics_attacks(
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    attack_category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    dt_from = _parse_date(date_from, "date_from")
    dt_to = _parse_date(date_to, "date_to")

    pred_q = db.query(IntrusionPrediction).filter(IntrusionPrediction.predicted_class == "ATTACK")
    alert_q = db.query(SecurityAlert)
    if dt_from:
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at >= dt_from)
        alert_q = alert_q.filter(SecurityAlert.created_at >= dt_from)
    if dt_to:
        pred_q = pred_q.filter(IntrusionPrediction.predicted_at <= dt_to)
        alert_q = alert_q.filter(SecurityAlert.created_at <= dt_to)
    if attack_category and attack_category != "ALL":
        pred_q = pred_q.filter(IntrusionPrediction.attack_category == attack_category)
        alert_q = alert_q.filter(SecurityAlert.attack_category == attack_category)

    cat_rows = (
        pred_q.with_entities(IntrusionPrediction.attack_category, func.count(IntrusionPrediction.id))
        .group_by(IntrusionPrediction.attack_category)
        .order_by(desc(func.count(IntrusionPrediction.id)))
        .all()
    )

    sev_rows = (
        alert_q.with_entities(SecurityAlert.severity, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity)
        .all()
    )

    top_ip_rows = (
        alert_q.with_entities(
            SecurityAlert.source_ip,
            func.count(SecurityAlert.id).label("alerts"),
            func.max(SecurityAlert.risk_score).label("max_risk"),
        )
        .group_by(SecurityAlert.source_ip)
        .order_by(desc("alerts"))
        .limit(8)
        .all()
    )

    # Daily attack trends (grouped in Python for cross-dialect SQLite/PostgreSQL safety)
    recent_alerts = alert_q.order_by(SecurityAlert.created_at).all()
    daily_map: dict[str, int] = {}
    for a in recent_alerts:
        day_key = a.created_at.strftime("%Y-%m-%d") if a.created_at else "Unknown"
        daily_map[day_key] = daily_map.get(day_key, 0) + 1

    return {
        "attack_category_distribution": [
            {"category": c, "count": int(cnt)} for c, cnt in cat_rows
        ],
        "threat_severity_distribution": [
            {"severity": s, "count": int(cnt)} for s, cnt in sev_rows
        ],
        "top_attacking_ips": [
            {"ip": ip, "alerts": int(cnt), "max_risk": round(float(mr or 0.0), 2)}
            for ip, cnt, mr in top_ip_rows
        ],
        "daily_attack_trends": [
            {"date": day, "attacks": cnt} for day, cnt in daily_map.items()
        ],
    }


@router.get("/protocols")
def analytics_protocols(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    rows = (
        db.query(NetworkFlow.protocol, func.sum(NetworkFlow.packet_count))
        .group_by(NetworkFlow.protocol)
        .all()
    )
    return {
        "protocol_distribution": [
            {"protocol": proto, "packets": int(cnt or 0)} for proto, cnt in rows
        ]
    }
