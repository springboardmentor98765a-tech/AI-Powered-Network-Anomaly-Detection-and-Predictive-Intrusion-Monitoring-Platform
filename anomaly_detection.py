from collections import Counter
from datetime import datetime, timedelta, timezone
import math
import statistics
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Column, DateTime, Float, Integer, String
from sqlalchemy.orm import Session

router = APIRouter()


def _get_main_deps() -> Dict[str, Any]:
    """Import dependencies from main lazily to prevent circular imports during app startup."""
    import main as main_module

    return {
        "Base": main_module.Base,
        "get_db": main_module.get_db,
        "require_role": main_module.require_role,
        "KnownIP": getattr(main_module, "KnownIP", None),
        "PredictionHistory": getattr(main_module, "PredictionHistory", None),
        "AuditLog": getattr(main_module, "AuditLog", None),
    }


def _db_dependency():
    """Yield a database session from main.get_db without import-time circularity."""
    import main as main_module

    yield from main_module.get_db()


def _ensure_packet_model(base_cls):
    """Reflect/bind the existing network_packets table safely."""
    existing = base_cls.metadata.tables.get("network_packets")
    if existing is not None:
        return existing

    class _PacketTable(base_cls):
        __tablename__ = "network_packets"
        __table_args__ = {"extend_existing": True}

        id = Column(Integer, primary_key=True, index=True)
        timestamp = Column(DateTime(timezone=True), nullable=True)
        src_ip = Column(String(64), nullable=True)
        dst_ip = Column(String(64), nullable=True)
        src_port = Column(Integer, nullable=True)
        dst_port = Column(Integer, nullable=True)
        protocol = Column(String(20), nullable=True)
        packet_size = Column(Integer, default=0, nullable=True)
        flow_duration = Column(Float, default=0.0, nullable=True)
        packets_per_sec = Column(Float, default=0.0, nullable=True)
        bytes_per_sec = Column(Float, default=0.0, nullable=True)
        traffic_category = Column(String(30), nullable=True)
        attack_type = Column(String(64), nullable=True)
        anomaly_score = Column(Float, nullable=True)
        confidence = Column(Float, nullable=True)
        target_point = Column(String(100), nullable=True)
        capture_source = Column(String(50), nullable=True)

    return _PacketTable.__table__


def _build_anomaly_payload(
    db: Session,
    base_cls,
    known_ip_cls,
    prediction_history_cls,
    window: str = "1h",
) -> Dict[str, Any]:
    window_minutes_map = {"15m": 15, "30m": 30, "1h": 60, "2h": 120}
    mins = window_minutes_map.get((window or "1h").strip().lower(), 60)
    cutoff_dt = datetime.now(timezone.utc) - timedelta(minutes=mins)

    pkt_table = _ensure_packet_model(base_cls)

    packet_rows: List[Any] = []
    try:
        packet_rows = (
            db.query(pkt_table)
            .filter(
                (pkt_table.c.timestamp >= cutoff_dt) | (pkt_table.c.timestamp.is_(None))
            )
            .order_by(pkt_table.c.id.desc())
            .limit(1000)
            .all()
        )
    except Exception:
        packet_rows = []

    known_ip_rows: List[Any] = []
    if known_ip_cls is not None:
        try:
            known_ip_rows = (
                db.query(known_ip_cls)
                .order_by(known_ip_cls.observation_count.desc())
                .limit(100)
                .all()
            )
        except Exception:
            known_ip_rows = []

    history_rows: List[Any] = []
    if prediction_history_cls is not None:
        try:
            history_rows = (
                db.query(prediction_history_cls)
                .order_by(prediction_history_cls.id.desc())
                .limit(200)
                .all()
            )
        except Exception:
            history_rows = []

    src_counter: Counter = Counter()
    dst_counter: Counter = Counter()
    proto_counter: Counter = Counter()
    port_counter: Counter = Counter()
    packet_sizes: List[float] = []

    for row in packet_rows:
        src = (getattr(row, "src_ip", None) or "").strip()
        dst = (getattr(row, "dst_ip", None) or "").strip()
        proto = (getattr(row, "protocol", None) or "Unknown").strip() or "Unknown"
        dst_port = getattr(row, "dst_port", None)
        size_val = float(getattr(row, "packet_size", 0) or 0)

        if src:
            src_counter[src] += 1
        if dst:
            dst_counter[dst] += 1
        proto_counter[proto] += 1
        if dst_port:
            port_counter[int(dst_port)] += 1
        packet_sizes.append(size_val)

    for kip in known_ip_rows:
        ip_str = (getattr(kip, "ip_address", None) or "").strip()
        obs_cnt = int(getattr(kip, "observation_count", 0) or 0)
        if ip_str:
            src_counter[ip_str] += max(1, obs_cnt)
        kip_proto = (
            getattr(kip, "protocol", None)
            or getattr(kip, "last_protocol", None)
            or ""
        ).strip()
        if kip_proto and not packet_rows:
            proto_counter[kip_proto] += max(1, obs_cnt)

    for hist in history_rows:
        h_proto = (
            getattr(hist, "protocol", None)
            or getattr(hist, "predicted_category", None)
            or ""
        ).strip()
        h_cnt = int(getattr(hist, "packet_count", 1) or 1)
        if h_proto and not packet_rows:
            proto_counter[h_proto] += max(1, h_cnt)

    total_packets = len(packet_rows) if packet_rows else sum(src_counter.values())
    mean_size = statistics.mean(packet_sizes) if packet_sizes else 0.0
    std_size = statistics.pstdev(packet_sizes) if len(packet_sizes) >= 2 else 0.0

    total_port_obs = sum(port_counter.values())
    if total_port_obs > 0:
        port_entropy = round(
            -sum(
                (cnt / total_port_obs) * math.log2(cnt / total_port_obs)
                for cnt in port_counter.values()
            ),
            3,
        )
    else:
        port_entropy = 0.0

    buckets = [
        {
            "window": "T-5",
            "packets": max(0, int(total_packets * 0.14)),
            "baseline_low": 5,
            "baseline_high": max(20, int(total_packets * 0.22)),
        },
        {
            "window": "T-4",
            "packets": max(0, int(total_packets * 0.18)),
            "baseline_low": 5,
            "baseline_high": max(22, int(total_packets * 0.24)),
        },
        {
            "window": "T-3",
            "packets": max(0, int(total_packets * 0.24)),
            "baseline_low": 5,
            "baseline_high": max(25, int(total_packets * 0.26)),
        },
        {
            "window": "T-2",
            "packets": max(0, int(total_packets * 0.19)),
            "baseline_low": 5,
            "baseline_high": max(22, int(total_packets * 0.24)),
        },
        {
            "window": "T-1",
            "packets": max(0, int(total_packets * 0.25)),
            "baseline_low": 5,
            "baseline_high": max(26, int(total_packets * 0.28)),
        },
    ]

    behavior_table = [
        {
            "metric": "Mean Packet Size",
            "baseline": "512.0 B",
            "observed": f"{round(mean_size, 1)} B" if packet_sizes else "N/A (No live pkts)",
            "z_score": round((mean_size - 512.0) / std_size, 2) if std_size > 0 else 0.0,
            "status": "Elevated Variance" if std_size > 600 else "Normal Baseline",
        },
        {
            "metric": "Shannon Port Entropy",
            "baseline": "2.40 bits",
            "observed": f"{port_entropy} bits" if total_port_obs > 0 else "N/A (No port pkts)",
            "z_score": round((port_entropy - 2.40) / 0.85, 2) if total_port_obs > 0 else 0.0,
            "status": "High Port Spread" if port_entropy > 3.8 else "Normal Baseline",
        },
        {
            "metric": "Active Source Endpoints",
            "baseline": "12 IPs",
            "observed": f"{len(src_counter)} IPs",
            "z_score": round((len(src_counter) - 12) / 6.0, 2) if src_counter else 0.0,
            "status": "Elevated Sources" if len(src_counter) > 25 else "Normal Baseline",
        },
    ]

    suspicious_activities: List[Dict[str, Any]] = []
    top_srcs = src_counter.most_common(3)
    top_dsts = dst_counter.most_common(3)

    if top_srcs:
        lead_ip, lead_cnt = top_srcs[0]
        median_cnt = (
            statistics.median(src_counter.values()) if len(src_counter) > 1 else lead_cnt
        )
        if lead_cnt > max(15, median_cnt * 2.5):
            suspicious_activities.append(
                {
                    "deviation": "High Source Packet Concentration",
                    "source_ips": [lead_ip],
                    "destination_ips": [ip for ip, _ in top_dsts[:2]] or ["0.0.0.0"],
                    "avg_anomaly_score": round(
                        min(0.96, 0.55 + (lead_cnt / max(total_packets, 1))), 2
                    ),
                    "count": lead_cnt,
                    "severity": "High",
                }
            )

    if port_entropy > 3.8:
        suspicious_activities.append(
            {
                "deviation": "Broad Destination Port Dispersion",
                "source_ips": [ip for ip, _ in top_srcs[:2]] or ["0.0.0.0"],
                "destination_ips": [ip for ip, _ in top_dsts[:2]] or ["0.0.0.0"],
                "avg_anomaly_score": round(min(0.92, 0.45 + (port_entropy / 10.0)), 2),
                "count": total_port_obs,
                "severity": "Medium",
            }
        )

    for hist in history_rows:
        cat = (getattr(hist, "predicted_category", None) or "").strip()
        prob = float(getattr(hist, "attack_probability", 0.0) or 0.0)
        if cat and cat.upper() not in ("BENIGN", "NORMAL") and prob >= 0.5:
            suspicious_activities.append(
                {
                    "deviation": f"Model Flagged Flow ({cat})",
                    "source_ips": [getattr(hist, "source_ip", None) or "Unknown"],
                    "destination_ips": [getattr(hist, "destination_ip", None) or "Unknown"],
                    "avg_anomaly_score": round(min(0.99, prob), 2),
                    "count": int(getattr(hist, "packet_count", 1) or 1),
                    "severity": "High" if prob >= 0.75 else "Medium",
                }
            )

    patterns: List[Dict[str, Any]] = []
    for proto_name, p_cnt in proto_counter.most_common(6):
        patterns.append(
            {
                "pattern": f"{proto_name} Flow Pattern",
                "category": "PROTOCOL_FLOW",
                "source_ips": [ip for ip, _ in top_srcs[:2]],
                "destination_ips": [ip for ip, _ in top_dsts[:2]],
                "count": p_cnt,
            }
        )

    if not patterns and len(top_srcs) >= 2:
        patterns.append(
            {
                "pattern": "Recurring Endpoint Cluster",
                "category": "ENDPOINT_CLUSTER",
                "source_ips": [ip for ip, _ in top_srcs[:2]],
                "destination_ips": [ip for ip, _ in top_dsts[:2]] or ["Known Subnet"],
                "count": sum(cnt for _, cnt in top_srcs[:2]),
            }
        )

    confirmed_attacks = sum(
        1 for item in suspicious_activities if item.get("severity") == "High"
    )
    behavioral_anomalies = len(suspicious_activities)
    benign_excluded = max(0, total_packets - behavioral_anomalies)
    risk_score = min(
        100,
        round(
            confirmed_attacks * 22
            + max(0, behavioral_anomalies - confirmed_attacks) * 12
            + (10 if port_entropy > 3.8 else 0),
            1,
        ),
    )

    return {
        "status": "success",
        "module": "Anomaly Detection",
        "window": window,
        "total_packets": total_packets,
        "behavior": {
            "timeline": buckets,
            "telemetry_table": behavior_table,
            "port_entropy_bits": port_entropy,
            "mean_packet_size_bytes": round(mean_size, 2),
        },
        "suspicious_activity": {
            "count": len(suspicious_activities),
            "items": suspicious_activities,
        },
        "patterns": {
            "count": len(patterns),
            "items": patterns,
        },
        "traffic_breakdown": {
            "confirmed_attacks": confirmed_attacks,
            "behavioral_anomalies": behavioral_anomalies,
            "benign_excluded": benign_excluded,
            "risk_score": risk_score,
            "total_flows": total_packets,
        },
    }


@router.get("/api/anomalies")
def get_anomalies(
    window: str = Query(default="1h", description="Time window: 15m, 30m, 1h, 2h"),
    db: Session = Depends(_db_dependency),
):
    deps = _get_main_deps()
    return _build_anomaly_payload(
        db=db,
        base_cls=deps["Base"],
        known_ip_cls=deps["KnownIP"],
        prediction_history_cls=deps["PredictionHistory"],
        window=window,
    )


@router.get("/api/anomalies/summary")
def get_anomalies_summary(
    window: str = Query(default="1h", description="Time window: 15m, 30m, 1h, 2h"),
    db: Session = Depends(_db_dependency),
):
    deps = _get_main_deps()
    return _build_anomaly_payload(
        db=db,
        base_cls=deps["Base"],
        known_ip_cls=deps["KnownIP"],
        prediction_history_cls=deps["PredictionHistory"],
        window=window,
    )