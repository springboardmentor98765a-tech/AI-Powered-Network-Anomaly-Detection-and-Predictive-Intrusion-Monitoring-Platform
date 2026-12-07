# ==========================================
# NETSHIELD AI - PREDICTION SMOKE TEST
# ==========================================

import json

from .prepare_training_data import (
    prepare_training_data
)

from .prediction_engine import (
    predict_network_flow
)


def test_prediction_engine():

    print("=" * 60)
    print("NETSHIELD AI - HYBRID ENGINE TEST")
    print("=" * 60)

    _, X_test, _, y_test = (
        prepare_training_data()
    )

    labels = [
        "Benign",
        "FTP-BruteForce",
        "SSH-Bruteforce"
    ]

    for label in labels:

        matching_records = X_test[
            y_test == label
        ]

        if matching_records.empty:

            print(f"No test records for {label}")

            continue

        sample = matching_records.iloc[0]

        features = sample.to_dict()

        result = predict_network_flow(
            features
        )

        print("\n" + "=" * 60)

        print(f"ACTUAL LABEL: {label}")

        print("=" * 60)

        print(
            json.dumps(
                result,
                indent=4
            )
        )

    print("\n" + "=" * 60)

    print("HYBRID ENGINE TEST COMPLETED")

    print("=" * 60)


if __name__ == "__main__":

    test_prediction_engine()