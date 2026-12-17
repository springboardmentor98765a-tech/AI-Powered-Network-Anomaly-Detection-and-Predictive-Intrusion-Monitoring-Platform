from collections import defaultdict
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Session
from app.api.dependencies import get_current_user
from app.database import get_db
from app.models import (
    AnomalyRecord,
    IntrusionForecast,
    NetworkFlow,
    SecurityAlert,
    SuspiciousReport,
    User,
)
from app.schemas import (
    AlertThreatIntelItem,
    AnalyticsAttackVectorItem,
    AnalyticsCountItem,
    AnalyticsDirectionItem,
    AnalyticsHostItem,
    AnalyticsIntrusionSummary,
    AnalyticsOverviewResponse,
    AnalyticsPeriodComparison,
    AnalyticsPortItem,
    AnalyticsProtocolItem,
    AnalyticsSecurityMetrics,
    AnalyticsSeverityCount,
    AnalyticsSeverityTrendPoint,
    AnalyticsSuspiciousSource,
    AnalyticsThreatIntelligence,
    AnalyticsTimeBucket,
)

router = APIRouter(prefix="/api/analytics", tags=["Analytics Dashboard"])

RESTRICTED_PORTS = {22, 23, 445, 3389, 5432, 6379}
KNOWN_BASELINE_IPS = {
    "192.168.1.1",
    "192.168.1.10",
    "192.168.1.15",
    "192.168.1.18",
    "192.168.1.22",
    "104.21.44.12",
    "8.8.8.8",
    "1.1.1.1",
    "172.217.16.14",
    "45.33.32.156",
}
WINDOW_SPECS = {
    "1h": {"delta": timedelta(hours=1), "buckets": 12, "step_seconds": 300, "fmt": "%H:%M"},
    "6h": {"delta": timedelta(hours=6), "buckets": 12, "step_seconds": 1800, "fmt": "%H:%M"},
    "24h": {"delta": timedelta(hours=24), "buckets": 12, "step_seconds": 7200, "fmt": "%H:%M"},
    "7d": {"delta": timedelta(days=7), "buckets": 7, "step_seconds": 86400, "fmt": "%m-%d"},
}


def _is_private_ip(ip: str | None) -> bool:
    parts = (ip or "").split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or a == 127


def _detect_direction(src_ip: str | None, dst_ip: str | None) -> str:
    src_priv = _is_private_ip(src_ip)
    dst_priv = _is_private_ip(dst_ip)
    if src_priv and not dst_priv:
        return "OUTBOUND"
    if not src_priv and dst_priv:
        return "INBOUND"
    return "INTERNAL"


def _naive(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    return ts.replace(tzinfo=None) if ts.tzinfo else ts


def _pct_change(current: int | float, previous: int | float) -> float | None:
    if previous and previous > 0:
        return round(((current - previous) / previous) * 100, 1)
    return None


def _new_bucket(label: str) -> dict:
    return {
        "bucket_label": label,
        "flow_count": 0,
        "total_bytes": 0,
        "suspicious_flow_count": 0,
        "anomaly_count": 0,
        "forecast_count": 0,
        "alert_count": 0,
        "_sev": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
    }


def _fixed_buckets_for(spec: dict, cutoff: datetime) -> tuple[list[dict], callable]:
    step = spec["step_seconds"]
    count = spec["buckets"]
    buckets = [
        _new_bucket((cutoff + timedelta(seconds=step * i)).strftime(spec["fmt"]))
        for i in range(count)
    ]

    def get_bucket(ts: datetime | None) -> dict | None:
        dt = _naive(ts)
        if dt is None or dt < cutoff:
            return None
        idx = int((dt - cutoff).total_seconds() // step)
        if idx < 0:
            return None
        if idx >= count:
            idx = count - 1
        return buckets[idx]

    return buckets, get_bucket


def _all_buckets_for(timestamps: list[datetime | None]) -> tuple[list[dict], callable]:
    clean = [dt for dt in (_naive(t) for t in timestamps) if dt is not None]
    if not clean:
        return [], lambda _ts: None
    min_ts, max_ts = min(clean), max(clean)
    monthly = (max_ts - min_ts).total_seconds() > 60 * 86400
    lookup: dict[str, dict] = {}
    buckets: list[dict] = []

    if monthly:
        cur = min_ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        end = max_ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        while cur <= end:
            bucket = _new_bucket(cur.strftime("%Y-%m"))
            lookup[cur.strftime("%Y-%m")] = bucket
            buckets.append(bucket)
            cur = (cur.replace(day=28) + timedelta(days=4)).replace(day=1)
        fmt = "%Y-%m"
    else:
        cur = min_ts.replace(hour=0, minute=0, second=0, microsecond=0)
        end = max_ts.replace(hour=0, minute=0, second=0, microsecond=0)
        while cur <= end:
            bucket = _new_bucket(cur.strftime("%m-%d"))
            lookup[cur.strftime("%Y-%m-%d")] = bucket
            buckets.append(bucket)
            cur += timedelta(days=1)
        fmt = "%Y-%m-%d"

    def get_bucket(ts: datetime | None) -> dict | None:
        dt = _naive(ts)
        if dt is None:
            return None
        return lookup.get(dt.strftime(fmt))

    return buckets, get_bucket


@router.get("/overview", response_model=AnalyticsOverviewResponse)
def get_analytics_overview(
    window: str = Query("24h"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    requested = (window or "24h").lower()
    window_key = requested if requested in WINDOW_SPECS else "all"
    spec = WINDOW_SPECS.get(window_key)
    now = datetime.utcnow()
    cutoff = now - spec["delta"] if spec else None

    flow_filters = [NetworkFlow.timestamp >= cutoff] if cutoff else []
    anomaly_filters = [AnomalyRecord.detected_at >= cutoff] if cutoff else []
    forecast_filters = [IntrusionForecast.predicted_at >= cutoff] if cutoff else []
    alert_filters = [SecurityAlert.created_at >= cutoff] if cutoff else []
    report_filters = [SuspiciousReport.created_at >= cutoff] if cutoff else []

    flagged_expr = or_(
        NetworkFlow.status != "NORMAL",
        and_(
            NetworkFlow.destination_port.in_(RESTRICTED_PORTS),
            ~NetworkFlow.source_ip.like("192.168.1.%"),
        ),
        and_(
            ~NetworkFlow.source_ip.in_(KNOWN_BASELINE_IPS),
            ~NetworkFlow.source_ip.like("192.168.1.%"),
        ),
    )

    # --- Flow aggregates (DB-side) ---
    flow_agg = (
        db.query(
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(NetworkFlow.packet_length), 0),
            func.coalesce(
                func.sum(case((NetworkFlow.status != "NORMAL", 1), else_=0)), 0
            ),
            func.coalesce(func.sum(case((flagged_expr, 1), else_=0)), 0),
        )
        .filter(*flow_filters)
        .one()
    )
    total_flows = int(flow_agg[0] or 0)
    total_bytes = int(flow_agg[1] or 0)
    suspicious_flows = int(flow_agg[2] or 0)
    flagged_flows = int(flow_agg[3] or 0)
    normal_flows = max(total_flows - suspicious_flows, 0)

    proto_rows = (
        db.query(
            NetworkFlow.protocol,
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(NetworkFlow.packet_length), 0),
        )
        .filter(*flow_filters)
        .group_by(NetworkFlow.protocol)
        .order_by(func.count(NetworkFlow.id).desc())
        .all()
    )
    protocols = [
        AnalyticsProtocolItem(
            protocol=protocol or "UNKNOWN",
            flow_count=int(count),
            total_bytes=int(total or 0),
        )
        for protocol, count, total in proto_rows
    ]

    # Direction breakdown via DB-grouped IP pairs classified in Python
    pair_rows = (
        db.query(
            NetworkFlow.source_ip,
            NetworkFlow.destination_ip,
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(NetworkFlow.packet_length), 0),
        )
        .filter(*flow_filters)
        .group_by(NetworkFlow.source_ip, NetworkFlow.destination_ip)
        .all()
    )
    direction_stats = {
        "OUTBOUND": {"flow_count": 0, "total_bytes": 0},
        "INBOUND": {"flow_count": 0, "total_bytes": 0},
        "INTERNAL": {"flow_count": 0, "total_bytes": 0},
    }
    for src_ip, dst_ip, count, total in pair_rows:
        direction = _detect_direction(src_ip, dst_ip)
        direction_stats[direction]["flow_count"] += int(count)
        direction_stats[direction]["total_bytes"] += int(total or 0)
    directions = [
        AnalyticsDirectionItem(
            direction=name,
            flow_count=stats["flow_count"],
            total_bytes=stats["total_bytes"],
        )
        for name, stats in direction_stats.items()
    ]

    # Host aggregates (source/destination separately, DB-side)
    src_rows = (
        db.query(
            NetworkFlow.source_ip,
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(NetworkFlow.packet_length), 0),
            func.coalesce(func.sum(case((flagged_expr, 1), else_=0)), 0),
        )
        .filter(*flow_filters)
        .group_by(NetworkFlow.source_ip)
        .all()
    )
    dst_rows = (
        db.query(
            NetworkFlow.destination_ip,
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(NetworkFlow.packet_length), 0),
            func.coalesce(func.sum(case((flagged_expr, 1), else_=0)), 0),
        )
        .filter(*flow_filters)
        .group_by(NetworkFlow.destination_ip)
        .all()
    )

    def _host_item(ip: str, role: str, count, total, flagged) -> AnalyticsHostItem:
        return AnalyticsHostItem(
            ip_address=ip,
            role=role,
            flow_count=int(count or 0),
            total_bytes=int(total or 0),
            flagged_count=int(flagged or 0),
        )

    sources = [_host_item(ip, "Source", c, b, f) for ip, c, b, f in src_rows]
    destinations = [_host_item(ip, "Destination", c, b, f) for ip, c, b, f in dst_rows]
    top_sources = sorted(
        sources, key=lambda h: (h.flow_count, h.total_bytes), reverse=True
    )[:5]
    top_destinations = sorted(
        destinations, key=lambda h: (h.flow_count, h.total_bytes), reverse=True
    )[:5]
    top_hosts = sorted(
        sources + destinations,
        key=lambda h: (h.flagged_count, h.flow_count),
        reverse=True,
    )[:8]

    # Top targeted ports (flagged-first)
    port_rows = (
        db.query(
            NetworkFlow.destination_port,
            func.count(NetworkFlow.id),
            func.coalesce(func.sum(case((flagged_expr, 1), else_=0)), 0),
        )
        .filter(*flow_filters, NetworkFlow.destination_port.isnot(None), NetworkFlow.destination_port > 0)
        .group_by(NetworkFlow.destination_port)
        .all()
    )
    top_targeted_ports = [
        AnalyticsPortItem(port=int(port), flow_count=int(count), flagged_count=int(flagged or 0))
        for port, count, flagged in sorted(
            port_rows,
            key=lambda row: (int(row[2] or 0), int(row[1] or 0)),
            reverse=True,
        )[:8]
    ]

    # --- Minimal row fetches for windowed records ---
    flow_points = (
        db.query(NetworkFlow.timestamp, NetworkFlow.packet_length, NetworkFlow.status)
        .filter(*flow_filters)
        .all()
    )
    anomaly_rows = (
        db.query(
            AnomalyRecord.detected_at,
            AnomalyRecord.classification,
            AnomalyRecord.risk_level,
            AnomalyRecord.risk_score,
            AnomalyRecord.source_ip,
            AnomalyRecord.destination_port,
        )
        .filter(*anomaly_filters)
        .all()
    )
    forecast_rows = (
        db.query(
            IntrusionForecast.predicted_at,
            IntrusionForecast.source_ip,
            IntrusionForecast.target_ip,
            IntrusionForecast.target_port,
            IntrusionForecast.protocol,
            IntrusionForecast.attack_vector,
            IntrusionForecast.intrusion_probability,
            IntrusionForecast.severity_tier,
            IntrusionForecast.mitigation_status,
        )
        .filter(*forecast_filters)
        .all()
    )
    alert_rows = (
        db.query(
            SecurityAlert.created_at,
            SecurityAlert.severity,
            SecurityAlert.priority_tier,
            SecurityAlert.alert_status,
            SecurityAlert.incident_id,
            SecurityAlert.source_ip,
        )
        .filter(*alert_filters)
        .all()
    )
    total_reports = (
        db.query(func.count(SuspiciousReport.id)).filter(*report_filters).scalar() or 0
    )
    report_rows = (
        db.query(SuspiciousReport)
        .filter(*report_filters)
        .order_by(SuspiciousReport.created_at.desc())
        .limit(20)
        .all()
    )

    # --- Time buckets ---
    if spec:
        buckets, get_bucket = _fixed_buckets_for(spec, cutoff)
    else:
        all_timestamps = (
            [r[0] for r in flow_points]
            + [r[0] for r in anomaly_rows]
            + [r[0] for r in forecast_rows]
            + [r[0] for r in alert_rows]
        )
        buckets, get_bucket = _all_buckets_for(all_timestamps)

    for ts, plen, status in flow_points:
        bucket = get_bucket(ts)
        if bucket is None:
            continue
        bucket["flow_count"] += 1
        bucket["total_bytes"] += int(plen or 0)
        if status != "NORMAL":
            bucket["suspicious_flow_count"] += 1

    for ts, classification, risk_level, risk_score, source_ip, dest_port in anomaly_rows:
        bucket = get_bucket(ts)
        if bucket is None:
            continue
        bucket["anomaly_count"] += 1
        level = (risk_level or "").strip().capitalize()
        if level in bucket["_sev"]:
            bucket["_sev"][level] += 1

    for row in forecast_rows:
        bucket = get_bucket(row[0])
        if bucket is not None:
            bucket["forecast_count"] += 1

    for row in alert_rows:
        bucket = get_bucket(row[0])
        if bucket is not None:
            bucket["alert_count"] += 1

    time_series = [
        AnalyticsTimeBucket(
            bucket_label=b["bucket_label"],
            flow_count=b["flow_count"],
            total_bytes=b["total_bytes"],
            anomaly_count=b["anomaly_count"],
            suspicious_flow_count=b["suspicious_flow_count"],
            forecast_count=b["forecast_count"],
            alert_count=b["alert_count"],
        )
        for b in buckets
    ]
    severity_trend = [
        AnalyticsSeverityTrendPoint(
            bucket_label=b["bucket_label"],
            critical=b["_sev"]["Critical"],
            high=b["_sev"]["High"],
            medium=b["_sev"]["Medium"],
            low=b["_sev"]["Low"],
        )
        for b in buckets
    ]

    # --- Previous window comparison ---
    if spec:
        prev_cutoff = cutoff - spec["delta"]
        prev_flow_agg = (
            db.query(
                func.count(NetworkFlow.id),
                func.coalesce(func.sum(NetworkFlow.packet_length), 0),
                func.coalesce(func.sum(case((flagged_expr, 1), else_=0)), 0),
                func.coalesce(func.sum(case((NetworkFlow.status != "NORMAL", 1), else_=0)), 0),
            )
            .filter(NetworkFlow.timestamp >= prev_cutoff, NetworkFlow.timestamp < cutoff)
            .one()
        )
        previous_flows = int(prev_flow_agg[0] or 0)
        previous_bytes = int(prev_flow_agg[1] or 0)
        previous_flagged = int(prev_flow_agg[2] or 0)
        previous_suspicious = int(prev_flow_agg[3] or 0)
        previous_anomalies = int(
            db.query(func.count(AnomalyRecord.id))
            .filter(AnomalyRecord.detected_at >= prev_cutoff, AnomalyRecord.detected_at < cutoff)
            .scalar()
            or 0
        )
        previous_forecasts = int(
            db.query(func.count(IntrusionForecast.id))
            .filter(
                IntrusionForecast.predicted_at >= prev_cutoff,
                IntrusionForecast.predicted_at < cutoff,
            )
            .scalar()
            or 0
        )
        previous_alerts = int(
            db.query(func.count(SecurityAlert.id))
            .filter(SecurityAlert.created_at >= prev_cutoff, SecurityAlert.created_at < cutoff)
            .scalar()
            or 0
        )
    else:
        previous_flows = previous_bytes = previous_flagged = previous_suspicious = 0
        previous_anomalies = previous_forecasts = previous_alerts = 0

    total_anomalies = len(anomaly_rows)
    total_forecasts = len(forecast_rows)
    total_alerts = len(alert_rows)

    period_comparison = AnalyticsPeriodComparison(
        previous_flows=previous_flows,
        previous_bytes=previous_bytes,
        previous_flagged_flows=previous_flagged,
        previous_suspicious_flows=previous_suspicious,
        previous_anomalies=previous_anomalies,
        previous_forecasts=previous_forecasts,
        previous_alerts=previous_alerts,
        flow_change_pct=_pct_change(total_flows, previous_flows),
        byte_change_pct=_pct_change(total_bytes, previous_bytes),
        flagged_change_pct=_pct_change(flagged_flows, previous_flagged),
        suspicious_change_pct=_pct_change(suspicious_flows, previous_suspicious),
        anomaly_change_pct=_pct_change(total_anomalies, previous_anomalies),
        forecast_change_pct=_pct_change(total_forecasts, previous_forecasts),
        alert_change_pct=_pct_change(total_alerts, previous_alerts),
    )

    # --- Threat intelligence aggregation ---
    classification_counts: dict[str, int] = defaultdict(int)
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for ts, classification, risk_level, risk_score, source_ip, dest_port in anomaly_rows:
        classification_counts[classification or "UNCLASSIFIED"] += 1
        level = (risk_level or "").strip().capitalize()
        severity_counts[level if level in severity_counts else "Low"] += 1

    vector_stats: dict[str, dict] = {}
    for row in forecast_rows:
        attack_vector = row[5] or "Unclassified"
        prob = float(row[6] or 0.0)
        if row[7] == "CRITICAL_INTRUSION":
            severity_counts["Critical"] += 1
        elif row[7] == "ELEVATED_PROBE":
            severity_counts["High"] += 1
        else:
            severity_counts["Low"] += 1
        stat = vector_stats.setdefault(attack_vector, {"count": 0, "sum": 0.0, "max": 0.0})
        stat["count"] += 1
        stat["sum"] += prob
        stat["max"] = max(stat["max"], prob)

    attack_vectors = [
        AnalyticsAttackVectorItem(
            attack_vector=vector,
            count=stat["count"],
            avg_probability=round(stat["sum"] / max(stat["count"], 1), 1),
            max_probability=round(stat["max"], 1),
        )
        for vector, stat in sorted(
            vector_stats.items(),
            key=lambda item: (item[1]["count"], item[1]["sum"] / max(item[1]["count"], 1)),
            reverse=True,
        )
    ]

    suspicious_source_stats: dict[str, dict] = defaultdict(
        lambda: {
            "anomaly_count": 0,
            "forecast_count": 0,
            "alert_count": 0,
            "max_risk_score": 0,
            "max_intrusion_probability": 0.0,
        }
    )
    for ts, classification, risk_level, risk_score, source_ip, dest_port in anomaly_rows:
        if not source_ip:
            continue
        st = suspicious_source_stats[source_ip]
        st["anomaly_count"] += 1
        st["max_risk_score"] = max(st["max_risk_score"], int(risk_score or 0))
    for row in forecast_rows:
        source_ip = row[1]
        if not source_ip:
            continue
        st = suspicious_source_stats[source_ip]
        st["forecast_count"] += 1
        st["max_intrusion_probability"] = max(
            st["max_intrusion_probability"], float(row[6] or 0.0)
        )
    for row in alert_rows:
        source_ip = row[5]
        if not source_ip:
            continue
        st = suspicious_source_stats[source_ip]
        st["alert_count"] += 1

    top_threat_sources = [
        AnalyticsSuspiciousSource(
            ip_address=ip,
            anomaly_count=st["anomaly_count"],
            forecast_count=st["forecast_count"],
            alert_count=st["alert_count"],
            max_risk_score=st["max_risk_score"],
            max_intrusion_probability=round(st["max_intrusion_probability"], 1),
        )
        for ip, st in sorted(
            suspicious_source_stats.items(),
            key=lambda item: (
                item[1]["anomaly_count"]
                + item[1]["forecast_count"]
                + item[1]["alert_count"],
                item[1]["max_risk_score"],
                item[1]["max_intrusion_probability"],
            ),
            reverse=True,
        )[:8]
    ]

    critical_forecasts = sum(1 for r in forecast_rows if r[7] == "CRITICAL_INTRUSION")
    elevated_forecasts = sum(1 for r in forecast_rows if r[7] == "ELEVATED_PROBE")
    watchlist_forecasts = sum(1 for r in forecast_rows if r[7] == "WATCHLIST")
    open_forecasts = sum(1 for r in forecast_rows if (r[8] or "OPEN") == "OPEN")
    mitigated_forecasts = sum(1 for r in forecast_rows if r[8] == "MITIGATED")
    ignored_forecasts = sum(1 for r in forecast_rows if r[8] == "IGNORED")
    forecast_probs = [float(r[6] or 0.0) for r in forecast_rows]
    intrusion_summary = AnalyticsIntrusionSummary(
        total_forecasts=total_forecasts,
        critical_forecasts=critical_forecasts,
        elevated_forecasts=elevated_forecasts,
        watchlist_forecasts=watchlist_forecasts,
        open_forecasts=open_forecasts,
        mitigated_forecasts=mitigated_forecasts,
        ignored_forecasts=ignored_forecasts,
        avg_probability=round(sum(forecast_probs) / len(forecast_probs), 1)
        if forecast_probs
        else 0.0,
        max_probability=round(max(forecast_probs), 1) if forecast_probs else 0.0,
    )

    dangerous_anomalies = classification_counts.get("DANGEROUS", 0)
    classification_order = ["DANGEROUS", "RISK_ASSESSED", "MISTAKE"]
    classification_distribution = [
        AnalyticsCountItem(label=label, count=classification_counts.get(label, 0))
        for label in classification_order
    ] + [
        AnalyticsCountItem(label=label, count=count)
        for label, count in classification_counts.items()
        if label not in classification_order
    ]
    severity_distribution = [
        AnalyticsSeverityCount(severity=level, count=severity_counts[level])
        for level in ["Critical", "High", "Medium", "Low"]
    ]

    # Alert / incident counts
    alert_status_counts: dict[str, int] = defaultdict(int)
    p1_alerts = 0
    active_incidents = 0
    resolved_incidents = 0
    for created_at, severity, priority_tier, alert_status, incident_id, source_ip in alert_rows:
        status = alert_status or "ACTIVE"
        alert_status_counts[status] += 1
        if priority_tier == "P1":
            p1_alerts += 1
        if (incident_id or status == "CONTAINED") and status != "RESOLVED":
            active_incidents += 1
        if incident_id and status == "RESOLVED":
            resolved_incidents += 1

    active_alerts = alert_status_counts.get("ACTIVE", 0)
    acknowledged_alerts = alert_status_counts.get("ACKNOWLEDGED", 0)
    contained_alerts = alert_status_counts.get("CONTAINED", 0)
    resolved_alerts = alert_status_counts.get("RESOLVED", 0)

    insights: list[str] = []
    if attack_vectors:
        top_vector = attack_vectors[0]
        insights.append(
            f"Most frequent predicted vector: {top_vector.attack_vector} "
            f"({top_vector.count} forecast(s), avg {top_vector.avg_probability}% probability)."
        )
    if top_threat_sources:
        top_src = top_threat_sources[0]
        insights.append(
            f"Top heuristic-flagged source {top_src.ip_address}: {top_src.anomaly_count} anomaly, "
            f"{top_src.forecast_count} forecast and {top_src.alert_count} alert record(s)."
        )
    if top_targeted_ports:
        top_port = top_targeted_ports[0]
        insights.append(
            f"Most flagged destination port: {top_port.port} "
            f"({top_port.flagged_count} flagged of {top_port.flow_count} flow(s))."
        )
    if severity_counts["Critical"] or severity_counts["High"]:
        insights.append(
            f"{severity_counts['Critical']} critical and {severity_counts['High']} high-risk "
            "detection record(s) in the selected window."
        )
    if total_alerts:
        insights.append(
            f"Alert posture: {active_alerts} active, {acknowledged_alerts} acknowledged, "
            f"{resolved_alerts} resolved out of {total_alerts} alert(s)."
        )
    if total_reports:
        insights.append(
            f"{int(total_reports)} analyst suspicious report(s) recorded in the selected window."
        )
    if not insights:
        insights.append("No detection telemetry recorded in the selected time window.")

    reports_payload = [
        AlertThreatIntelItem(
            id=r.id,
            source_ip=r.source_ip or "",
            destination_ip=r.destination_ip or "",
            severity=r.severity or "Medium",
            status=r.status or "PENDING_LEAD_REVIEW",
            reason=r.reason or "",
            clearance_violation=r.clearance_violation or "None",
        )
        for r in report_rows
    ]

    threat_intelligence = AnalyticsThreatIntelligence(
        total_detected_threats=total_anomalies + total_forecasts,
        critical_threats=severity_counts["Critical"],
        high_risk_threats=severity_counts["High"],
        intelligence_basis="HEURISTIC_TELEMETRY",
        classification_distribution=classification_distribution,
        severity_distribution=severity_distribution,
        attack_vectors=attack_vectors,
        top_suspicious_sources=top_threat_sources,
        intrusion_summary=intrusion_summary,
        reports=reports_payload,
        total_reports=int(total_reports),
        insights=insights,
    )

    intrusion_distribution = [
        AnalyticsCountItem(label="CRITICAL_INTRUSION", count=critical_forecasts),
        AnalyticsCountItem(label="ELEVATED_PROBE", count=elevated_forecasts),
        AnalyticsCountItem(label="WATCHLIST", count=watchlist_forecasts),
    ]
    alert_status_distribution = [
        AnalyticsCountItem(label=status, count=alert_status_counts.get(status, 0))
        for status in ["ACTIVE", "ACKNOWLEDGED", "CONTAINED", "RESOLVED"]
    ]

    security_metrics = AnalyticsSecurityMetrics(
        total_monitored_flows=total_flows,
        normal_flows=normal_flows,
        suspicious_flows=suspicious_flows,
        flagged_flows=flagged_flows,
        total_anomalies=total_anomalies,
        dangerous_anomalies=dangerous_anomalies,
        total_forecasts=total_forecasts,
        critical_forecasts=critical_forecasts,
        total_alerts=total_alerts,
        active_alerts=active_alerts,
        acknowledged_alerts=acknowledged_alerts,
        contained_alerts=contained_alerts,
        resolved_alerts=resolved_alerts,
        p1_alerts=p1_alerts,
        active_incidents=active_incidents,
        resolved_incidents=resolved_incidents,
        alert_resolution_rate_pct=round(
            (resolved_alerts / total_alerts) * 100, 1
        )
        if total_alerts
        else 0.0,
        anomaly_distribution=classification_distribution,
        intrusion_distribution=intrusion_distribution,
        alert_status_distribution=alert_status_distribution,
    )

    return AnalyticsOverviewResponse(
        window=window_key,
        total_flows=total_flows,
        total_bytes=total_bytes,
        flagged_flows=flagged_flows,
        normal_flows=normal_flows,
        suspicious_flows=suspicious_flows,
        total_anomalies=total_anomalies,
        dangerous_anomalies=dangerous_anomalies,
        total_forecasts=total_forecasts,
        critical_forecasts=critical_forecasts,
        total_alerts=total_alerts,
        p1_alerts=p1_alerts,
        active_incidents=active_incidents,
        protocols=protocols,
        top_hosts=top_hosts,
        top_sources=top_sources,
        top_destinations=top_destinations,
        directions=directions,
        time_series=time_series,
        severity_trend=severity_trend,
        top_targeted_ports=top_targeted_ports,
        period_comparison=period_comparison,
        threat_intelligence=threat_intelligence,
        security_metrics=security_metrics,
    )
