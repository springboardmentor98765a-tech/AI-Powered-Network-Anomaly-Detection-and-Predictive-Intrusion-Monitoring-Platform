"""
Build the 48 live prediction features from stored CapturedPacket records.

Forward = sender of the first packet.
Backward = the opposite direction.

Packet lengths currently use CapturedPacket.length (frame length).
"""

from collections import defaultdict
from datetime import datetime
from math import sqrt

from app.prediction.features import feature_names


PROTOCOL_NUMBERS = {
    "TCP": 6,
    "UDP": 17,
    "ICMP": 1,
    "ICMPv6": 58,
    "IGMP": 2,
    "SCTP": 132,
}

FLAG_BITS = {
    "FIN Flag Cnt": 0x01,
    "SYN Flag Cnt": 0x02,
    "RST Flag Cnt": 0x04,
    "PSH Flag Cnt": 0x08,
    "ACK Flag Cnt": 0x10,
    "URG Flag Cnt": 0x20,
}


def _timestamp(packet):
    value = packet.captured_at

    if isinstance(value, datetime):
        return value.timestamp()

    return float(value)


def _stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0

    values = [float(v) for v in values]

    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)

    return (
        min(values),
        max(values),
        mean,
        sqrt(variance),
    )


def _iat(values):
    values = sorted(values)

    if len(values) < 2:
        return {
            "total": 0.0,
            "mean": 0.0,
            "std": 0.0,
            "max": 0.0,
            "min": 0.0,
        }

    gaps = [
        (values[i] - values[i - 1]) * 1_000_000
        for i in range(1, len(values))
    ]

    minimum, maximum, mean, std = _stats(gaps)

    return {
        "total": sum(gaps),
        "mean": mean,
        "std": std,
        "max": maximum,
        "min": minimum,
    }


def _endpoint(ip, port):
    return (str(ip), int(port or 0))


def _flow_key(packet):
    source = _endpoint(packet.src_ip, packet.src_port)
    destination = _endpoint(packet.dst_ip, packet.dst_port)

    return (
        tuple(sorted((source, destination))),
        str(packet.transport).upper(),
    )


def _build_one_flow(packets):
    packets = sorted(packets, key=_timestamp)

    first = packets[0]

    initiator = _endpoint(first.src_ip, first.src_port)
    responder = _endpoint(first.dst_ip, first.dst_port)

    forward = []
    backward = []

    for packet in packets:
        source = _endpoint(packet.src_ip, packet.src_port)

        if source == initiator:
            forward.append(packet)
        else:
            backward.append(packet)

    all_times = [_timestamp(p) for p in packets]
    fwd_times = [_timestamp(p) for p in forward]
    bwd_times = [_timestamp(p) for p in backward]

    duration_us = (
        max(all_times) - min(all_times)
    ) * 1_000_000

    duration_seconds = duration_us / 1_000_000

    fwd_lengths = [float(p.length or 0) for p in forward]
    bwd_lengths = [float(p.length or 0) for p in backward]
    all_lengths = fwd_lengths + bwd_lengths

    fwd_min, fwd_max, fwd_mean, fwd_std = _stats(fwd_lengths)
    bwd_min, bwd_max, bwd_mean, bwd_std = _stats(bwd_lengths)
    pkt_min, pkt_max, pkt_mean, pkt_std = _stats(all_lengths)

    flow_iat = _iat(all_times)
    fwd_iat = _iat(fwd_times)
    bwd_iat = _iat(bwd_times)

    total_fwd = len(forward)
    total_bwd = len(backward)
    total_packets = len(packets)

    total_fwd_bytes = sum(fwd_lengths)
    total_bwd_bytes = sum(bwd_lengths)
    total_bytes = total_fwd_bytes + total_bwd_bytes

    protocol = PROTOCOL_NUMBERS.get(
        str(first.transport).upper(), 0
    )

    features = {
        "Dst Port": int(first.dst_port or 0),
        "Protocol": protocol,
        "Flow Duration": duration_us,

        "Tot Fwd Pkts": total_fwd,
        "Tot Bwd Pkts": total_bwd,
        "TotLen Fwd Pkts": total_fwd_bytes,
        "TotLen Bwd Pkts": total_bwd_bytes,

        "Fwd Pkt Len Max": fwd_max,
        "Fwd Pkt Len Min": fwd_min,
        "Fwd Pkt Len Mean": fwd_mean,
        "Fwd Pkt Len Std": fwd_std,

        "Bwd Pkt Len Max": bwd_max,
        "Bwd Pkt Len Min": bwd_min,
        "Bwd Pkt Len Mean": bwd_mean,
        "Bwd Pkt Len Std": bwd_std,

        "Flow Byts/s": (
            total_bytes / duration_seconds
            if duration_seconds > 0 else 0.0
        ),
        "Flow Pkts/s": (
            total_packets / duration_seconds
            if duration_seconds > 0 else 0.0
        ),

        "Flow IAT Mean": flow_iat["mean"],
        "Flow IAT Std": flow_iat["std"],
        "Flow IAT Max": flow_iat["max"],
        "Flow IAT Min": flow_iat["min"],

        "Fwd IAT Tot": fwd_iat["total"],
        "Fwd IAT Mean": fwd_iat["mean"],
        "Fwd IAT Std": fwd_iat["std"],
        "Fwd IAT Max": fwd_iat["max"],
        "Fwd IAT Min": fwd_iat["min"],

        "Bwd IAT Tot": bwd_iat["total"],
        "Bwd IAT Mean": bwd_iat["mean"],
        "Bwd IAT Std": bwd_iat["std"],
        "Bwd IAT Max": bwd_iat["max"],
        "Bwd IAT Min": bwd_iat["min"],

        "Fwd Pkts/s": (
            total_fwd / duration_seconds
            if duration_seconds > 0 else 0.0
        ),
        "Bwd Pkts/s": (
            total_bwd / duration_seconds
            if duration_seconds > 0 else 0.0
        ),

        "Pkt Len Min": pkt_min,
        "Pkt Len Max": pkt_max,
        "Pkt Len Mean": pkt_mean,
        "Pkt Len Std": pkt_std,
        "Pkt Len Var": pkt_std ** 2,

        "Down/Up Ratio": (
            total_bwd / total_fwd if total_fwd else 0.0
        ),

        "Pkt Size Avg": pkt_mean,
        "Fwd Seg Size Avg": fwd_mean,
        "Bwd Seg Size Avg": bwd_mean,
    }

    for feature_name, bit in FLAG_BITS.items():
        features[feature_name] = sum(
            1
            for packet in packets
            if int(packet.tcp_flags or 0) & bit
        )

    # Ensure the dictionary always follows the model's exact feature list.
    expected = feature_names()

    return {
        name: float(features.get(name, 0.0))
        for name in expected
    }


def build_live_flows(packets):
    """
    Group packets into bidirectional flows and calculate model features.

    Returns a list of dictionaries containing:
      src_ip, dst_ip, transport, features
    """

    grouped = defaultdict(list)

    for packet in packets:
        if not packet.src_ip or not packet.dst_ip:
            continue

        transport = str(packet.transport).upper()

        if transport not in PROTOCOL_NUMBERS:
            continue

        grouped[_flow_key(packet)].append(packet)

    results = []

    for flow_packets in grouped.values():
        flow_packets.sort(key=_timestamp)

        first = flow_packets[0]

        results.append({
            "src_ip": first.src_ip,
            "dst_ip": first.dst_ip,
            "transport": first.transport,
            "packet_count": len(flow_packets),
            "features": _build_one_flow(flow_packets),
        })

    return results