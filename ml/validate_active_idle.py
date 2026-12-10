
import sys
import statistics

sys.path.insert(0, "ml")

from live_packet_details import capture_packet_details
from live_flow_features import (
    group_packets_into_flows,
    calculate_flow_features,
)


def calculate_expected_periods(timestamps):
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
        value for value in active_periods if value > 0
    ]

    idle_periods = [
        value for value in idle_periods if value > 0
    ]

    return active_periods, idle_periods


def get_stats(values):
    if not values:
        return 0.0, 0.0, 0.0, 0.0

    return (
        statistics.mean(values),
        statistics.pstdev(values) if len(values) > 1 else 0.0,
        max(values),
        min(values),
    )


packets = capture_packet_details(
    interface="Wi-Fi",
    duration=10,
)

flows = group_packets_into_flows(packets)

active_keys = [
    "Active Mean",
    " Active Std",
    " Active Max",
    " Active Min",
]

idle_keys = [
    "Idle Mean",
    " Idle Std",
    " Idle Max",
    " Idle Min",
]

print("\nActive / Idle validation")
print("=" * 100)

for index, flow_packets in enumerate(flows.values(), 1):
    flow_packets = sorted(
        flow_packets,
        key=lambda packet: packet["timestamp"],
    )

    timestamps = [
        packet["timestamp"] for packet in flow_packets
    ]

    features = calculate_flow_features(flow_packets)

    active, idle = calculate_expected_periods(timestamps)

    expected = get_stats(active) + get_stats(idle)

    actual = tuple(
        features[key] for key in active_keys + idle_keys
    )

    match = all(
        abs(a - e) < 1.0
        for a, e in zip(actual, expected)
    )

    print(
        f"Flow {index} | Packets: {len(flow_packets)} "
        f"| Active periods: {len(active)} "
        f"| Idle periods: {len(idle)} "
        f"| Match: {match}"
    )

    if not match:
        print("  Actual:  ", actual)
        print("  Expected:", expected)
