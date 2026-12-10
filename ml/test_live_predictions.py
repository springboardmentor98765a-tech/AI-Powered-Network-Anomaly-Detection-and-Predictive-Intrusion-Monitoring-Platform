
import sys

sys.path.insert(0, "ml")

import live_flow_predictor as predictor


print("Starting live packet capture...")
packets = predictor.capture_packet_details(
    interface="Wi-Fi",
    duration=10,
)

print("\nGrouping packets into flows...")
flows = predictor.group_packets_into_flows(packets)

print("\nRunning ML predictions...")
print("=" * 60)

prediction_count = 0

for flow_key, flow_packets in flows.items():

    if not flow_packets:
        continue

    features = predictor.calculate_flow_features(
        flow_packets
    )

    prediction = predictor.predict_flow(features)

    prediction_count += 1

    print(f"\nFlow: {flow_key}")
    print(
        "Packets:",
        len(flow_packets)
    )
    print(
        "Predicted category:",
        prediction["predicted_category"]
    )
    print(
        "Category probability:",
        prediction["category_probability"],
        "%"
    )
    print(
        "Preliminary attack probability:",
        prediction["attack_probability"],
        "%"
    )
    print(
        "Preliminary risk score:",
        prediction["preliminary_risk_score"]
    )

print("\n" + "=" * 60)
print("Captured packets:", len(packets))
print("Flows predicted:", prediction_count)
print("Live prediction test completed.")
