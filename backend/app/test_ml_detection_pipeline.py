import json

from pathlib import Path
from uuid import uuid4

import pandas as pd

from sqlalchemy import select, func

from .database import SessionLocal

from .models import SecurityAlert, AlertSource

from .ml_detection_pipeline import process_network_flow


FEATURE_COLUMNS = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Max",
    "Bwd Pkt Len Max",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "ACK Flag Cnt",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Fwd Pkt Len Std",
    "Bwd Pkt Len Std",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min"
]


DATASET_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "cic.csv"
)


def load_test_samples():

    target_labels = [
        "benign",
        "ftp-bruteforce",
        "ssh-bruteforce"
    ]

    samples = {}

    for chunk in pd.read_csv(
        DATASET_PATH,
        chunksize=50000,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        labels = (
            chunk["Label"]
            .astype(str)
            .str.strip()
            .str.lower()
        )

        for label in target_labels:

            if label in samples:

                continue

            matching = chunk.loc[
                labels == label,
                FEATURE_COLUMNS
            ]

            matching = matching.apply(
                pd.to_numeric,
                errors="coerce"
            )

            matching = matching.replace(
                [float("inf"), float("-inf")],
                float("nan")
            ).dropna()

            if not matching.empty:

                samples[label] = (
                    matching.iloc[0]
                    .astype(float)
                    .to_dict()
                )

        if len(samples) == len(target_labels):

            break

    missing = [
        label
        for label in target_labels
        if label not in samples
    ]

    if missing:

        raise RuntimeError(
            f"Missing dataset samples: {missing}"
        )

    return samples


def run_tests():

    print("=" * 65)
    print("NETSHIELD AI - ACTUAL ML DETECTION PIPELINE")
    print("=" * 65)

    print("\nLoading historical network flow samples...")

    samples = load_test_samples()

    db = SessionLocal()

    test_reference = f"ML-PIPELINE-TEST-{uuid4()}"

    created_count = 0

    try:

        for label, features in samples.items():

            print("\n" + "-" * 65)

            print("Dataset Label:", label)

            result = process_network_flow(
                db=db,
                features=features,
                source_reference=(
                    f"{test_reference}-{label}"
                ),
                source=AlertSource.HISTORICAL
            )

            prediction = result["prediction"]

            alert = result["alert"]

            print(
                "ML Predicted Class:",
                prediction["random_forest"]["predicted_class"]
            )

            print(
                "ML Confidence:",
                prediction["random_forest"]["confidence"]
            )

            print(
                "Anomaly Detected:",
                prediction["isolation_forest"]["is_anomaly"]
            )

            print(
                "Threat Assessment:",
                prediction["assessment"]["classification"]
            )

            print("\nAlert Result:")

            print(json.dumps(alert, indent=4))

            if alert["alert_created"]:

                created_count += 1

                saved_alert = db.get(
                    SecurityAlert,
                    alert["alert_id"]
                )

                assert saved_alert is not None

                assert saved_alert.risk_score is not None

                assert saved_alert.priority is not None

                assert saved_alert.response_due_at is not None

                assert (
                    saved_alert.source
                    == AlertSource.HISTORICAL
                )

            else:

                assert alert["alert_id"] is None

            print("Pipeline verification: PASSED")

        # Verify database insertions

        count_statement = select(
            func.count(SecurityAlert.id)
        ).where(
            SecurityAlert.source_reference.startswith(
                test_reference
            )
        )

        stored_count = db.scalar(count_statement)

        assert stored_count == created_count

        # Remove temporary test records

        db.rollback()

        remaining_count = db.scalar(count_statement)

        assert remaining_count == 0

        print("\n" + "=" * 65)

        print("PIPELINE INTEGRATION TESTS PASSED")

        print("Network flows processed:", len(samples))

        print("Temporary alerts generated:", created_count)

        print("Temporary records remaining:", remaining_count)

        print("=" * 65)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()