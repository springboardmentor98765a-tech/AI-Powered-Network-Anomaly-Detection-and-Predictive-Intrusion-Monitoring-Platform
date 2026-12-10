
from live_packet_details import capture_packet_details
from live_flow_features import (
    group_packets_into_flows,
    calculate_flow_features,
)
from predict_flow import predict_flow


def run_live_flow_predictions(
    interface="4",
    duration=5,
):
    """
    Capture live packet details and predict each flow.

    Predictions are preliminary model outputs, not confirmed alerts.
    """

    packets = capture_packet_details(
        interface=interface,
        duration=duration,
    )

    flows = group_packets_into_flows(packets)

    predictions = []

    for flow_packets in flows.values():
        if not flow_packets:
            continue

        features = calculate_flow_features(flow_packets)
        prediction = predict_flow(features)

        first_packet = flow_packets[0]

        predictions.append({
            "protocol": first_packet.get("protocol", "Unknown"),
            "source_ip": first_packet.get("src_ip", ""),
            "source_port": first_packet.get("src_port", 0),
            "destination_ip": first_packet.get("dst_ip", ""),
            "destination_port": first_packet.get("dst_port", 0),
            "packet_count": len(flow_packets),
            "prediction": prediction,
        })

    return {
        "captured_packets": len(packets),
        "identified_flows": len(flows),
        "predictions": predictions,
        "note": (
            "Preliminary ML predictions based on captured flow features. "
            "Predictions are not confirmed security incidents."
        ),
    }


if __name__ == "__main__":
    result = run_live_flow_predictions()

    print("\nNetShield AI - Live Flow Predictions")
    print("=" * 60)
    print("Captured packets:", result["captured_packets"])
    print("Identified flows:", result["identified_flows"])

    for index, flow in enumerate(
        result["predictions"],
        start=1,
    ):
        print(f"\nFlow #{index}")
        print("Protocol:", flow["protocol"])
        print("Source:", flow["source_ip"], flow["source_port"])
        print(
            "Destination:",
            flow["destination_ip"],
            flow["destination_port"],
        )
        print("Packets:", flow["packet_count"])
        print("Prediction:", flow["prediction"])
