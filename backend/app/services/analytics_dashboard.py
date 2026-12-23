"""Module 6 analytics assembled from existing traffic, anomaly, model, and alert data."""
from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.anomaly_models import SuspiciousActivityReport
from app.models import SecurityAlert
from app.network_models import NetworkCaptureSession, NetworkPacket
from app.services.anomaly_detection import build_anomaly_analysis
from app.services.intrusion_prediction import build_prediction_analysis, get_model_status

WINDOW_OPTIONS = (15, 30, 60, 120)
DAY_NAMES = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _traffic_analysis(points: list[dict], captured_minutes: int) -> dict:
    counts = [point["packet_count"] for point in points]
    baseline = counts[:-5]
    recent = counts[-5:]
    baseline_mean = statistics.fmean(baseline) if baseline else 0.0
    baseline_std = statistics.pstdev(baseline) if len(baseline) > 1 else 0.0
    recent_rate = statistics.fmean(recent) if recent else 0.0
    spike_threshold = max(baseline_mean + 2 * baseline_std, baseline_mean * 2, 10.0)
    abnormal_threshold = max(baseline_mean + baseline_std, baseline_mean * 1.5, 5.0)

    if captured_minutes < 3 or not baseline or sum(baseline) == 0:
        state = "INSUFFICIENT_DATA"
        explanation = "Capture at least a few active minutes to build a traffic baseline."
    elif recent_rate >= spike_threshold and recent_rate > 0:
        state = "SPIKE"
        explanation = "The latest five-minute average is at least twice the baseline and exceeds its two-standard-deviation threshold."
    elif recent_rate >= abnormal_threshold and recent_rate > 0:
        state = "ABNORMAL"
        explanation = "The latest five-minute average is above the baseline variation threshold."
    else:
        state = "NORMAL"
        explanation = "The latest five-minute average remains within the observed baseline variation."

    return {
        "status": state,
        "explanation": explanation,
        "baseline_packets_per_minute": round(baseline_mean, 2),
        "baseline_stddev": round(baseline_std, 2),
        "recent_packets_per_minute": round(recent_rate, 2),
        "abnormal_threshold": round(abnormal_threshold, 2),
        "spike_threshold": round(spike_threshold, 2),
        "captured_minutes": captured_minutes,
        "formula": "Compare latest 5-minute packets/minute with the earlier window mean; abnormal >= max(mean + 1σ, 1.5×mean, 5), spike >= max(mean + 2σ, 2×mean, 10).",
        "is_heuristic": True,
    }


def _trend_patterns(db: Session, now: datetime, lookback_days: int = 90) -> dict:
    cutoff = now - timedelta(days=lookback_days)
    alerts = db.scalars(select(SecurityAlert).where(SecurityAlert.first_seen >= cutoff)).all()
    reports = db.scalars(select(SuspiciousActivityReport).where(SuspiciousActivityReport.created_at >= cutoff)).all()
    buckets: dict[tuple[int, int], dict] = defaultdict(lambda: {"dates": set(), "alerts": 0, "reports": 0, "high": 0})
    for alert in alerts:
        if (alert.evidence or {}).get("demo"):
            continue
        observed_times = [alert.first_seen]
        if alert.last_seen.date() != alert.first_seen.date():
            observed_times.append(alert.last_seen)
        for timestamp in observed_times:
            bucket = buckets[(timestamp.weekday(), timestamp.hour)]
            bucket["dates"].add(timestamp.date().isoformat())
            bucket["alerts"] += 1
            bucket["high"] += int(alert.priority == "HIGH")
    for report in reports:
        timestamp = report.created_at
        bucket = buckets[(timestamp.weekday(), timestamp.hour)]
        bucket["dates"].add(timestamp.date().isoformat())
        bucket["reports"] += 1

    patterns = []
    for (weekday, hour), values in buckets.items():
        active_days = len(values["dates"])
        patterns.append({
            "day": DAY_NAMES[weekday],
            "weekday": weekday,
            "hour": hour,
            "window": f"{hour:02d}:00–{(hour + 1) % 24:02d}:00",
            "active_days": active_days,
            "alert_count": values["alerts"],
            "high_priority_count": values["high"],
            "analyst_report_count": values["reports"],
            "recurring": active_days >= 2,
            "observed_dates": sorted(values["dates"]),
        })
    patterns.sort(key=lambda item: (item["recurring"], item["active_days"], item["alert_count"] + item["analyst_report_count"]), reverse=True)
    return {
        "lookback_days": lookback_days,
        "event_count": len(alerts) + len(reports),
        "recurring_pattern_count": sum(1 for item in patterns if item["recurring"]),
        "patterns": patterns[:30],
        "method": "Group persisted predicted alerts and analyst-submitted suspicious reports by weekday and hour; a time window is called recurring when observed on at least two separate dates.",
    }


def build_analytics_dashboard(db: Session, window_minutes: int = 60) -> dict:
    if window_minutes not in WINDOW_OPTIONS:
        raise ValueError(f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.")

    now = datetime.now(timezone.utc)
    traffic_capture = db.scalar(select(NetworkCaptureSession).order_by(NetworkCaptureSession.started_at.desc()).limit(1))
    traffic = {
        "capture_id": traffic_capture.id if traffic_capture else None,
        "interface_name": traffic_capture.interface_name if traffic_capture else None,
        "window_minutes": window_minutes,
        "packet_count": 0,
        "total_bytes": 0,
        "unique_sources": 0,
        "unique_destinations": 0,
        "protocols": [],
        "timeline": [],
    }
    traffic_analysis = _traffic_analysis([], 0)
    if traffic_capture:
        start = now - timedelta(minutes=window_minutes)
        rows = db.execute(
            select(
                func.date_trunc("minute", NetworkPacket.captured_at).label("minute"),
                func.count(NetworkPacket.id),
                func.coalesce(func.sum(NetworkPacket.packet_length), 0),
            ).where(
                NetworkPacket.capture_id == traffic_capture.id,
                NetworkPacket.captured_at >= start,
            ).group_by("minute").order_by("minute")
        ).all()
        bucket_map = {row.minute.replace(second=0, microsecond=0): (int(row[1]), int(row[2])) for row in rows}
        first_minute = now.replace(second=0, microsecond=0) - timedelta(minutes=window_minutes - 1)
        points = []
        for offset in range(window_minutes):
            minute = first_minute + timedelta(minutes=offset)
            count, size = bucket_map.get(minute, (0, 0))
            points.append({"timestamp": minute.isoformat(), "packet_count": count, "total_bytes": size})
        totals = db.execute(select(
            func.count(NetworkPacket.id),
            func.coalesce(func.sum(NetworkPacket.packet_length), 0),
            func.count(func.distinct(NetworkPacket.source_ip)),
            func.count(func.distinct(NetworkPacket.destination_ip)),
        ).where(NetworkPacket.capture_id == traffic_capture.id, NetworkPacket.captured_at >= start)).one()
        protocol_rows = db.execute(select(
            NetworkPacket.protocol,
            func.count(NetworkPacket.id),
            func.coalesce(func.sum(NetworkPacket.packet_length), 0),
        ).where(NetworkPacket.capture_id == traffic_capture.id, NetworkPacket.captured_at >= start)
          .group_by(NetworkPacket.protocol).order_by(func.count(NetworkPacket.id).desc()).limit(10)).all()
        traffic.update(
            packet_count=int(totals[0] or 0), total_bytes=int(totals[1] or 0),
            unique_sources=int(totals[2] or 0), unique_destinations=int(totals[3] or 0),
            protocols=[{"protocol": row[0] or "UNKNOWN", "packet_count": int(row[1]), "total_bytes": int(row[2])} for row in protocol_rows],
            timeline=points,
        )
        captured_minutes = sum(1 for point in points if point["packet_count"] > 0)
        traffic_analysis = _traffic_analysis(points, captured_minutes)

    prediction = None
    prediction_error = None
    try:
        prediction = build_prediction_analysis(db, window_minutes)
    except Exception:
        prediction_error = "Prediction analysis is unavailable. Check Module 4 model status."
    model_status = get_model_status()

    anomaly = None
    anomaly_error = None
    try:
        anomaly = build_anomaly_analysis(db, window_minutes)
    except Exception:
        anomaly_error = "Suspicious-activity analysis is unavailable."

    alerts = db.scalars(select(SecurityAlert).order_by(SecurityAlert.last_seen.desc()).limit(100)).all()
    trend = _trend_patterns(db, now)
    findings = (anomaly or {}).get("classifications", [])
    max_suspicion = max((int(item.get("risk_score") or 0) for item in findings), default=0)
    model_metrics = (model_status.get("metrics") or {})
    measured_accuracy = model_metrics.get("accuracy")
    observed_days = int(((prediction or {}).get("daily_history") or {}).get("observed_days") or 0)

    return {
        "generated_at": now,
        "window_minutes": window_minutes,
        "traffic": traffic,
        "traffic_analysis": traffic_analysis,
        "prediction": {
            "status": model_status.get("status", "UNAVAILABLE"),
            "model_metrics": model_metrics,
            "metrics_note": model_status.get("evaluation_note"),
            "analysis_error": prediction_error,
            "flow_count": len((prediction or {}).get("predictions") or []),
            "predictions": (prediction or {}).get("predictions") or [],
            "risk_distribution": (prediction or {}).get("risk_distribution") or {},
            "daily_history": (prediction or {}).get("daily_history") or {"observed_days": observed_days, "points": []},
            "recurrent_flows": (prediction or {}).get("recurrent_patterns") or [],
        },
        "alerts": [{
            "id": item.id, "title": item.title, "reason": item.reason,
            "priority": item.priority, "risk_score": item.risk_score,
            "source_ip": item.source_ip, "destination_ip": item.destination_ip,
            "source_port": item.source_port, "destination_port": item.destination_port,
            "protocol": item.protocol, "status": item.status,
            "first_seen": item.first_seen.isoformat(), "last_seen": item.last_seen.isoformat(),
        } for item in alerts],
        "anomaly": {
            "summary": (anomaly or {}).get("summary") or {},
            "classifications": findings,
            "error": anomaly_error,
        },
        "attack_trends": trend,
        "metrics": {
            "model_accuracy": {
                "score": round(float(measured_accuracy) * 100) if measured_accuracy is not None else None,
                "status": "MEASURED" if measured_accuracy is not None else "UNAVAILABLE",
                "source": "Module 4 stratified holdout evaluation" if measured_accuracy is not None else "Train the Module 4 model to record holdout accuracy.",
            },
            "forecast_accuracy": {
                "score": round(float(measured_accuracy) * 100) if measured_accuracy is not None else None,
                "status": "ESTIMATED_PROXY" if measured_accuracy is not None else "UNAVAILABLE",
                "source": (
                    "Estimated from Module 4's real stratified holdout accuracy. It is a proxy, not a direct measure against future attack outcomes."
                    if measured_accuracy is not None
                    else "Train the Module 4 model to calculate a holdout-based estimate. No labelled future attack outcomes are stored."
                ),
            },
            "forecast_evidence": {
                "score": min(100, round(observed_days / 30 * 100)),
                "observed_days": observed_days,
                "target_days": 30,
                "label": "Historical data coverage; not forecast accuracy.",
            },
            "suspicious_activity": {
                "score": max_suspicion,
                "finding_count": len(findings),
                "label": "Highest current rule-based finding risk in the selected window.",
            },
            "database_health": {"score": 100, "status": "CONNECTED", "detail": "Dashboard data loaded from the configured database."},
            "api_health": {"score": 100, "status": "OPERATIONAL", "detail": "Analytics API responded successfully."},
            "data_sources": {
                "traffic": "AVAILABLE" if traffic_capture else "NO_CAPTURE",
                "prediction": model_status.get("status", "UNAVAILABLE"),
                "anomaly": "AVAILABLE" if anomaly is not None else "UNAVAILABLE",
                "alerts": "AVAILABLE",
            },
            "api_components": {
                "Network monitoring": "AVAILABLE" if traffic_capture else "NO_CAPTURE_DATA",
                "Intrusion prediction": "AVAILABLE" if prediction is not None else "UNAVAILABLE",
                "Anomaly analysis": "AVAILABLE" if anomaly is not None else "UNAVAILABLE",
                "Alert management": "AVAILABLE",
            },
        },
    }
