
import sys

sys.path.insert(0, "ml")

import live_flow_predictor as predictor


packets = predictor.capture_packet_details(duration=10)
flows = predictor.group_packets_into_flows(packets)

print("\nTCP FEATURE VALIDATION")
print("=" * 70)

checked = 0
mismatches = 0

for flow_key, flow in flows.items():

    if not flow:
        continue

    flow = sorted(flow, key=lambda p: p["timestamp"])
    first_packet = flow[0]

    forward_endpoint = (
        first_packet["src_ip"],
        first_packet["src_port"],
    )

    forward_packets = [
        p for p in flow
        if (p["src_ip"], p["src_port"]) == forward_endpoint
    ]

    backward_packets = [
        p for p in flow
        if (p["src_ip"], p["src_port"]) != forward_endpoint
    ]

    forward_tcp = [
        p for p in forward_packets
        if p["protocol"] == "TCP"
    ]

    backward_tcp = [
        p for p in backward_packets
        if p["protocol"] == "TCP"
    ]

    expected_forward_window = (
        forward_tcp[0]["tcp_window_size"]
        if forward_tcp else 0
    )

    expected_backward_window = (
        backward_tcp[0]["tcp_window_size"]
        if backward_tcp else 0
    )

    expected_forward_payload_count = sum(
        1 for p in forward_packets
        if p["tcp_payload_length"] > 0
    )

    forward_tcp_headers = [
        p["tcp_header_length"]
        for p in forward_tcp
        if p["tcp_header_length"] > 0
    ]

    expected_min_tcp_header = (
        min(forward_tcp_headers)
        if forward_tcp_headers else 0
    )

    features = predictor.calculate_flow_features(flow)

    comparisons = [
        (
            "Forward initial window",
            expected_forward_window,
            features["Init_Win_bytes_forward"],
        ),
        (
            "Backward initial window",
            expected_backward_window,
            features[" Init_Win_bytes_backward"],
        ),
        (
            "Forward payload packet count",
            expected_forward_payload_count,
            features[" act_data_pkt_fwd"],
        ),
        (
            "Minimum forward TCP header",
            expected_min_tcp_header,
            features[" min_seg_size_forward"],
        ),
    ]

    checked += 1

    print(f"\nFlow: {flow_key}")

    for name, expected, actual in comparisons:

        match = expected == actual

        print(
            f"{name}: expected={expected}, "
            f"actual={actual}, match={match}"
        )

        if not match:
            mismatches += 1

print("\n" + "=" * 70)
print("Flows checked:", checked)
print("Calculation mismatches:", mismatches)
