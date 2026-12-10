
import math
import statistics
from collections import defaultdict

from live_packet_details import capture_packet_details


MODEL_FEATURES = [
    ' Destination Port',
    ' Flow Duration',
    ' Total Fwd Packets',
    ' Total Backward Packets',
    'Total Length of Fwd Packets',
    ' Total Length of Bwd Packets',
    ' Fwd Packet Length Max',
    ' Fwd Packet Length Min',
    ' Fwd Packet Length Mean',
    ' Fwd Packet Length Std',
    'Bwd Packet Length Max',
    ' Bwd Packet Length Min',
    ' Bwd Packet Length Mean',
    ' Bwd Packet Length Std',
    'Flow Bytes/s',
    ' Flow Packets/s',
    ' Flow IAT Mean',
    ' Flow IAT Std',
    ' Flow IAT Max',
    ' Flow IAT Min',
    'Fwd IAT Total',
    ' Fwd IAT Mean',
    ' Fwd IAT Std',
    ' Fwd IAT Max',
    ' Fwd IAT Min',
    'Bwd IAT Total',
    ' Bwd IAT Mean',
    ' Bwd IAT Std',
    ' Bwd IAT Max',
    ' Bwd IAT Min',
    'Fwd PSH Flags',
    ' Fwd URG Flags',
    ' Fwd Header Length',
    ' Bwd Header Length',
    'Fwd Packets/s',
    ' Bwd Packets/s',
    ' Min Packet Length',
    ' Max Packet Length',
    ' Packet Length Mean',
    ' Packet Length Std',
    ' Packet Length Variance',
    'FIN Flag Count',
    ' SYN Flag Count',
    ' RST Flag Count',
    ' PSH Flag Count',
    ' ACK Flag Count',
    ' URG Flag Count',
    ' CWE Flag Count',
    ' ECE Flag Count',
    ' Down/Up Ratio',
    ' Average Packet Size',
    ' Avg Fwd Segment Size',
    ' Avg Bwd Segment Size',
    ' Fwd Header Length.1',
    'Subflow Fwd Packets',
    ' Subflow Fwd Bytes',
    ' Subflow Bwd Packets',
    ' Subflow Bwd Bytes',
    'Init_Win_bytes_forward',
    ' Init_Win_bytes_backward',
    ' act_data_pkt_fwd',
    ' min_seg_size_forward',
    'Active Mean',
    ' Active Std',
    ' Active Max',
    ' Active Min',
    'Idle Mean',
    ' Idle Std',
    ' Idle Max',
    ' Idle Min',
]


def safe_mean(values):
    return statistics.mean(values) if values else 0.0


def safe_std(values):
    return statistics.pstdev(values) if len(values) > 1 else 0.0


def safe_min(values):
    return min(values) if values else 0.0


def safe_max(values):
    return max(values) if values else 0.0


def get_flow_key(packet):
    endpoint_a = (
        packet["src_ip"],
        packet["src_port"]
    )

    endpoint_b = (
        packet["dst_ip"],
        packet["dst_port"]
    )

    endpoints = tuple(sorted([endpoint_a, endpoint_b]))

    return (
        packet["protocol"],
        endpoints[0],
        endpoints[1]
    )


def get_header_length(packet):
    ip_header = packet["ip_header_length"]

    if packet["protocol"] == "TCP":
        transport_header = packet["tcp_header_length"]

    elif packet["protocol"] == "UDP":
        transport_header = 8

    else:
        transport_header = 0

    return ip_header + transport_header


def calculate_flow_features(flow_packets):
    flow_packets = sorted(
        flow_packets,
        key=lambda packet: packet["timestamp"]
    )

    first_packet = flow_packets[0]

    forward_endpoint = (
        first_packet["src_ip"],
        first_packet["src_port"]
    )

    forward_packets = []
    backward_packets = []

    for packet in flow_packets:

        source_endpoint = (
            packet["src_ip"],
            packet["src_port"]
        )

        if source_endpoint == forward_endpoint:
            forward_packets.append(packet)
        else:
            backward_packets.append(packet)

    all_lengths = [
        packet["packet_length"]
        for packet in flow_packets
    ]

    fwd_lengths = [
        packet["packet_length"]
        for packet in forward_packets
    ]

    bwd_lengths = [
        packet["packet_length"]
        for packet in backward_packets
    ]

    timestamps = [
        packet["timestamp"]
        for packet in flow_packets
    ]

    fwd_times = [
        packet["timestamp"]
        for packet in forward_packets
    ]

    bwd_times = [
        packet["timestamp"]
        for packet in backward_packets
    ]

    # CIC-IDS2017 flow duration and IAT values use microseconds.
    duration_us = (
        timestamps[-1] - timestamps[0]
    ) * 1_000_000

    duration_seconds = max(
        timestamps[-1] - timestamps[0],
        0.000001
    )

    def calculate_iats(times):
        return [
            (times[index] - times[index - 1]) * 1_000_000
            for index in range(1, len(times))
        ]

    flow_iats = calculate_iats(timestamps)
    fwd_iats = calculate_iats(fwd_times)
    bwd_iats = calculate_iats(bwd_times)

    fwd_bytes = sum(fwd_lengths)
    bwd_bytes = sum(bwd_lengths)
    total_bytes = sum(all_lengths)

    fwd_header_length = sum(
        get_header_length(packet)
        for packet in forward_packets
    )

    bwd_header_length = sum(
        get_header_length(packet)
        for packet in backward_packets
    )

    # TCP flag bits.
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20
    ECE = 0x40
    CWR = 0x80

    def flag_count(flag):
        return sum(
            1 for packet in flow_packets
            if packet["tcp_flags"] & flag
        )

    fwd_psh = sum(
        1 for packet in forward_packets
        if packet["tcp_flags"] & PSH
    )

    fwd_urg = sum(
        1 for packet in forward_packets
        if packet["tcp_flags"] & URG
    )

    # Active and idle periods:
    # A gap greater than one second is treated as idle.
    active_periods = []
    idle_periods = []

    active_start = timestamps[0]
    active_last = timestamps[0]

    for timestamp in timestamps[1:]:

        gap = timestamp - active_last

        if gap > 1.0:
            active_periods.append(
                (active_last - active_start) * 1_000_000
            )

            idle_periods.append(
                gap * 1_000_000
            )

            active_start = timestamp

        active_last = timestamp

    active_periods.append(
        (active_last - active_start) * 1_000_000
    )

    active_periods = [
        value for value in active_periods
        if value > 0
    ]

    idle_periods = [
        value for value in idle_periods
        if value > 0
    ]

    first_fwd_tcp = next(
        (
            packet for packet in forward_packets
            if packet["protocol"] == "TCP"
        ),
        None
    )

    first_bwd_tcp = next(
        (
            packet for packet in backward_packets
            if packet["protocol"] == "TCP"
        ),
        None
    )

    forward_windows = [
        packet["tcp_window_size"]
        for packet in forward_packets
        if packet["protocol"] == "TCP"
    ]

    forward_tcp_headers = [
        packet["tcp_header_length"]
        for packet in forward_packets
        if packet["protocol"] == "TCP"
        and packet["tcp_header_length"] > 0
    ]

    features = {
        ' Destination Port': first_packet["dst_port"],
        ' Flow Duration': max(duration_us, 0),

        ' Total Fwd Packets': len(forward_packets),
        ' Total Backward Packets': len(backward_packets),

        'Total Length of Fwd Packets': fwd_bytes,
        ' Total Length of Bwd Packets': bwd_bytes,

        ' Fwd Packet Length Max': safe_max(fwd_lengths),
        ' Fwd Packet Length Min': safe_min(fwd_lengths),
        ' Fwd Packet Length Mean': safe_mean(fwd_lengths),
        ' Fwd Packet Length Std': safe_std(fwd_lengths),

        'Bwd Packet Length Max': safe_max(bwd_lengths),
        ' Bwd Packet Length Min': safe_min(bwd_lengths),
        ' Bwd Packet Length Mean': safe_mean(bwd_lengths),
        ' Bwd Packet Length Std': safe_std(bwd_lengths),

        'Flow Bytes/s': total_bytes / duration_seconds,
        ' Flow Packets/s': len(flow_packets) / duration_seconds,

        ' Flow IAT Mean': safe_mean(flow_iats),
        ' Flow IAT Std': safe_std(flow_iats),
        ' Flow IAT Max': safe_max(flow_iats),
        ' Flow IAT Min': safe_min(flow_iats),

        'Fwd IAT Total': sum(fwd_iats),
        ' Fwd IAT Mean': safe_mean(fwd_iats),
        ' Fwd IAT Std': safe_std(fwd_iats),
        ' Fwd IAT Max': safe_max(fwd_iats),
        ' Fwd IAT Min': safe_min(fwd_iats),

        'Bwd IAT Total': sum(bwd_iats),
        ' Bwd IAT Mean': safe_mean(bwd_iats),
        ' Bwd IAT Std': safe_std(bwd_iats),
        ' Bwd IAT Max': safe_max(bwd_iats),
        ' Bwd IAT Min': safe_min(bwd_iats),

        'Fwd PSH Flags': fwd_psh,
        ' Fwd URG Flags': fwd_urg,

        ' Fwd Header Length': fwd_header_length,
        ' Bwd Header Length': bwd_header_length,

        'Fwd Packets/s': len(forward_packets) / duration_seconds,
        ' Bwd Packets/s': len(backward_packets) / duration_seconds,

        ' Min Packet Length': safe_min(all_lengths),
        ' Max Packet Length': safe_max(all_lengths),
        ' Packet Length Mean': safe_mean(all_lengths),
        ' Packet Length Std': safe_std(all_lengths),
        ' Packet Length Variance': (
            safe_std(all_lengths) ** 2
        ),

        'FIN Flag Count': flag_count(FIN),
        ' SYN Flag Count': flag_count(SYN),
        ' RST Flag Count': flag_count(RST),
        ' PSH Flag Count': flag_count(PSH),
        ' ACK Flag Count': flag_count(ACK),
        ' URG Flag Count': flag_count(URG),
        ' CWE Flag Count': flag_count(CWR),
        ' ECE Flag Count': flag_count(ECE),

        ' Down/Up Ratio': (
            len(backward_packets) / len(forward_packets)
            if forward_packets else 0
        ),

        ' Average Packet Size': safe_mean(all_lengths),
        ' Avg Fwd Segment Size': safe_mean(fwd_lengths),
        ' Avg Bwd Segment Size': safe_mean(bwd_lengths),

        ' Fwd Header Length.1': fwd_header_length,

        'Subflow Fwd Packets': len(forward_packets),
        ' Subflow Fwd Bytes': fwd_bytes,
        ' Subflow Bwd Packets': len(backward_packets),
        ' Subflow Bwd Bytes': bwd_bytes,

        'Init_Win_bytes_forward': (
            first_fwd_tcp["tcp_window_size"]
            if first_fwd_tcp else 0
        ),

        ' Init_Win_bytes_backward': (
            first_bwd_tcp["tcp_window_size"]
            if first_bwd_tcp else 0
        ),

        ' act_data_pkt_fwd': sum(
            1 for packet in forward_packets
            if packet["tcp_payload_length"] > 0
        ),

        ' min_seg_size_forward': safe_min(
            forward_tcp_headers
        ),

        'Active Mean': safe_mean(active_periods),
        ' Active Std': safe_std(active_periods),
        ' Active Max': safe_max(active_periods),
        ' Active Min': safe_min(active_periods),

        'Idle Mean': safe_mean(idle_periods),
        ' Idle Std': safe_std(idle_periods),
        ' Idle Max': safe_max(idle_periods),
        ' Idle Min': safe_min(idle_periods),
    }

    # Ensure the returned feature names and order match the model.
    return {
        name: float(features.get(name, 0))
        for name in MODEL_FEATURES
    }


def group_packets_into_flows(packets):
    grouped = defaultdict(list)

    for packet in packets:
        grouped[get_flow_key(packet)].append(packet)

    return grouped


if __name__ == "__main__":

    packets = capture_packet_details(
        interface="Wi-Fi",
        duration=10
    )

    flows = group_packets_into_flows(packets)

    print("\nLive flow feature test")
    print("=" * 55)
    print("Parsed packets:", len(packets))
    print("Identified flows:", len(flows))
    print("Expected model features:", len(MODEL_FEATURES))
    print("=" * 55)

    for index, flow_packets in enumerate(
        flows.values(),
        start=1
    ):

        features = calculate_flow_features(flow_packets)

        print(f"\nFlow #{index}")
        print("Protocol:", flow_packets[0]["protocol"])
        print("Packets:", len(flow_packets))
        print("Feature count:", len(features))

        print("Destination port:",
              features[' Destination Port'])

        print("Flow duration (microseconds):",
              round(features[' Flow Duration'], 2))

        print("Forward packets:",
              features[' Total Fwd Packets'])

        print("Backward packets:",
              features[' Total Backward Packets'])

        print("Flow bytes/s:",
              round(features['Flow Bytes/s'], 2))

        print("TCP SYN flags:",
              features[' SYN Flag Count'])

        print("TCP ACK flags:",
              features[' ACK Flag Count'])

        print("Feature names match model:",
              list(features.keys()) == MODEL_FEATURES)
