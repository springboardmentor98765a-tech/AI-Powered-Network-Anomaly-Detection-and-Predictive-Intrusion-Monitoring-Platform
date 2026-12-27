"""Convert Aggregated Flows into ML-Compatible Feature Vectors."""

from __future__ import annotations

import statistics
from datetime import datetime, timezone
from typing import Any, Dict, List

from network_sensor.flow_extractor import FlowAccumulator


def _safe_stats(values: List[int]) -> tuple[float, float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    if len(values) == 1:
        v = float(values[0])
        return v, v, v, 0.0
    return (
        float(max(values)),
        float(min(values)),
        float(statistics.mean(values)),
        float(statistics.pstdev(values)),
    )


def flow_to_feature_dict(flow: FlowAccumulator) -> Dict[str, Any]:
    """Compute the 28 CICIDS2017-aligned flow features from a FlowAccumulator."""
    duration_us = max((flow.end_ts - flow.start_ts) * 1_000_000.0, 1.0)
    duration_sec = duration_us / 1_000_000.0

    fwd_count = len(flow.fwd_lengths)
    bwd_count = len(flow.bwd_lengths)
    total_packets = fwd_count + bwd_count

    fwd_bytes = float(sum(flow.fwd_lengths))
    bwd_bytes = float(sum(flow.bwd_lengths))
    total_bytes = fwd_bytes + bwd_bytes

    fwd_max, fwd_min, fwd_mean, fwd_std = _safe_stats(flow.fwd_lengths)
    bwd_max, bwd_min, bwd_mean, bwd_std = _safe_stats(flow.bwd_lengths)

    ts_sorted = sorted(flow.timestamps)
    iats_us = [
        (ts_sorted[i] - ts_sorted[i - 1]) * 1_000_000.0
        for i in range(1, len(ts_sorted))
    ]
    if iats_us:
        iat_mean = float(statistics.mean(iats_us))
        iat_std = float(statistics.pstdev(iats_us)) if len(iats_us) > 1 else 0.0
        iat_max = float(max(iats_us))
        iat_min = float(min(iats_us))
    else:
        iat_mean = iat_std = iat_max = iat_min = 0.0

    down_up_ratio = float(bwd_count / fwd_count) if fwd_count > 0 else 0.0
    avg_packet_size = float(total_bytes / total_packets) if total_packets > 0 else 0.0

    features = {
        "Destination Port": int(flow.dst_port),
        "Flow Duration": round(duration_us, 2),
        "Total Fwd Packets": fwd_count,
        "Total Backward Packets": bwd_count,
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Fwd Packet Length Max": fwd_max,
        "Fwd Packet Length Min": fwd_min,
        "Fwd Packet Length Mean": round(fwd_mean, 4),
        "Fwd Packet Length Std": round(fwd_std, 4),
        "Bwd Packet Length Max": bwd_max,
        "Bwd Packet Length Min": bwd_min,
        "Bwd Packet Length Mean": round(bwd_mean, 4),
        "Bwd Packet Length Std": round(bwd_std, 4),
        "Flow Bytes/s": round(total_bytes / duration_sec, 4),
        "Flow Packets/s": round(total_packets / duration_sec, 4),
        "Flow IAT Mean": round(iat_mean, 4),
        "Flow IAT Std": round(iat_std, 4),
        "Flow IAT Max": round(iat_max, 4),
        "Flow IAT Min": round(iat_min, 4),
        "FIN Flag Count": flow.fin_count,
        "SYN Flag Count": flow.syn_count,
        "RST Flag Count": flow.rst_count,
        "PSH Flag Count": flow.psh_count,
        "ACK Flag Count": flow.ack_count,
        "URG Flag Count": flow.urg_count,
        "Down/Up Ratio": round(down_up_ratio, 4),
        "Average Packet Size": round(avg_packet_size, 4),
    }

    return {
        "source_ip": flow.src_ip,
        "dest_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "packet_count": total_packets,
        "byte_count": int(total_bytes),
        "duration_ms": round(duration_sec * 1000.0, 3),
        "timestamp": datetime.fromtimestamp(flow.end_ts, tz=timezone.utc).isoformat(),
        "features": features,
    }
