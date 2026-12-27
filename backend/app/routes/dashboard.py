from fastapi import APIRouter, Depends
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    AnomalyDetection,
    AuditLog,
    Incident,
    IntrusionPrediction,
    NetworkFlow,
    SecurityAlert,
    Team,
    User,
)
from app.services.anomaly_service import format_anomaly_row, get_anomaly_summary
from app.services.network_service import get_traffic_analytics, sensor_state
from app.utils.permissions import any_authenticated_role

router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"],
)


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    total_users = db.query(User).count()
    active_users = db.query(User).filter(User.is_active == True).count()
    total_teams = db.query(Team).count()
    total_audit_events = db.query(AuditLog).count()

    recent_logs = db.query(AuditLog).order_by(desc(AuditLog.timestamp)).limit(5).all()
    traffic = get_traffic_analytics(db, limit=10)
    anomaly_summary = get_anomaly_summary(db)
    total_analyzed = anomaly_summary["total_analyzed"]
    benign_pct = (
        round((anomaly_summary["normal_count"] / total_analyzed) * 100.0, 2)
        if total_analyzed > 0
        else 100.0
    )

    attacks_detected = db.query(IntrusionPrediction).filter(
        IntrusionPrediction.predicted_class == "ATTACK"
    ).count()
    active_incidents = db.query(Incident).filter(
        Incident.status.in_(["NEW", "INVESTIGATING"])
    ).count()
    critical_alerts = db.query(SecurityAlert).filter(
        SecurityAlert.severity == "CRITICAL"
    ).count()

    attack_dist_rows = (
        db.query(
            IntrusionPrediction.attack_category,
            func.count(IntrusionPrediction.id),
        )
        .filter(IntrusionPrediction.predicted_class == "ATTACK")
        .group_by(IntrusionPrediction.attack_category)
        .all()
    )

    recent_alerts_rows = (
        db.query(SecurityAlert)
        .order_by(desc(SecurityAlert.created_at), desc(SecurityAlert.id))
        .limit(6)
        .all()
    )

    recent_anomalies_rows = (
        db.query(AnomalyDetection)
        .filter(AnomalyDetection.classification != "NORMAL")
        .order_by(desc(AnomalyDetection.detected_at), desc(AnomalyDetection.id))
        .limit(6)
        .all()
    )

    suspicious_ips = (
        db.query(
            NetworkFlow.source_ip,
            func.count(AnomalyDetection.id).label("anomaly_hits"),
            func.max(AnomalyDetection.anomaly_score).label("max_score"),
        )
        .join(AnomalyDetection, AnomalyDetection.flow_id == NetworkFlow.id)
        .filter(AnomalyDetection.classification != "NORMAL")
        .group_by(NetworkFlow.source_ip)
        .order_by(desc("anomaly_hits"), desc("max_score"))
        .limit(5)
        .all()
    )

    return {
        "total_users": total_users,
        "active_users": active_users,
        "total_teams": total_teams,
        "total_audit_events": total_audit_events,
        "total_packets": traffic["summary"]["total_packets"],
        "total_flows": traffic["summary"]["total_flows"],
        "anomalies_detected": anomaly_summary["anomalous_count"],
        "suspicious_flows": anomaly_summary["suspicious_count"],
        "attacks_detected": attacks_detected,
        "active_incidents": active_incidents,
        "critical_anomalies": max(
            anomaly_summary["severity_distribution"].get("CRITICAL", 0),
            critical_alerts,
        ),
        "benign_percentage": benign_pct,
        "sensor": sensor_state.snapshot(db),
        "anomaly_summary": anomaly_summary,
        "attack_distribution": [
            {"category": c, "count": int(cnt)} for c, cnt in attack_dist_rows
        ],
        "traffic_trend": traffic["traffic_trend"],
        "protocol_distribution": traffic["protocol_distribution"],
        "top_suspicious_ips": [
            {
                "ip": ip,
                "anomaly_hits": int(hits),
                "max_score": round(float(score or 0.0), 2),
            }
            for ip, hits, score in suspicious_ips
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "attack_category": a.attack_category,
                "source_ip": a.source_ip,
                "dest_ip": a.dest_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in recent_alerts_rows
        ],
        "recent_anomalies": [format_anomaly_row(r) for r in recent_anomalies_rows],
        "recent_activity": [
            {
                "id": log.id,
                "action": log.action,
                "status": log.status,
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
                "actor_user_id": log.actor_user_id,
            }
            for log in recent_logs
        ],
    }
