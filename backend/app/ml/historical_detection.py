from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from .features import FEATURE_COLUMNS
from .prediction_engine import predict_network_flow


BACKEND_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = BACKEND_DIR / "data" / "cic.csv"


def assess_risk(result):

    probabilities = result["random_forest"]["class_probabilities"]

    attack_probability = 1 - float(
        probabilities.get("Benign", 0)
    )

    is_anomaly = result["isolation_forest"]["is_anomaly"]

    risk_score = min(
        100,
        round(
            attack_probability * 80
            + (20 if is_anomaly else 0),
            2
        )
    )

    if risk_score >= 90:
        risk_level = "CRITICAL"

    elif risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 20:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    return {
        "attack_probability": round(attack_probability, 4),
        "risk_score": risk_score,
        "risk_level": risk_level
    }


def run_historical_detection(
    limit: int = 100,
    offset: int = 0
):

    if not DATASET_PATH.exists():
        raise FileNotFoundError("Historical dataset not found.")

    df = pd.read_csv(
        DATASET_PATH,
        usecols=FEATURE_COLUMNS + ["Timestamp", "Label"],
        skiprows=range(1, offset + 1),
        nrows=limit,
        low_memory=False
    )

    for column in FEATURE_COLUMNS:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    df = df.replace([np.inf, -np.inf], np.nan)

    records = []

    classification_counts = Counter()

    risk_counts = Counter()

    skipped = 0

    for index, row in df.iterrows():

        if row[FEATURE_COLUMNS].isna().any():
            skipped += 1
            continue

        features = {
            column: float(row[column])
            for column in FEATURE_COLUMNS
        }

        result = predict_network_flow(features)

        risk = assess_risk(result)

        classification = result["assessment"]["classification"]

        classification_counts[classification] += 1

        risk_counts[risk["risk_level"]] += 1

        records.append({
            "flow_id": offset + int(index) + 1,
            "timestamp": str(row["Timestamp"]),
            "actual_label": str(row["Label"]),
            "predicted_class":
                result["random_forest"]["predicted_class"],
            "confidence":
                result["random_forest"]["confidence"],
            "is_anomaly":
                result["isolation_forest"]["is_anomaly"],
            "anomaly_score":
                result["isolation_forest"]["anomaly_score"],
            "classification": classification,
            "attack_probability":
                risk["attack_probability"],
            "risk_score": risk["risk_score"],
            "risk_level": risk["risk_level"],
            "requires_review":
                result["assessment"]["requires_review"]
        })

    total = len(records)

    anomalies = sum(
        record["is_anomaly"]
        for record in records
    )

    review_count = sum(
        record["requires_review"]
        for record in records
    )

    average_risk = (
        sum(record["risk_score"] for record in records) / total
        if total else 0
    )

    return {
        "source": "CIC-IDS2018",
        "mode": "HISTORICAL_REPLAY",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "offset": offset,
        "requested_records": limit,
        "processed_records": total,
        "skipped_records": skipped,
        "anomalies_detected": anomalies,
        "requires_review": review_count,
        "classification_distribution": dict(classification_counts),
        "risk_distribution": dict(risk_counts),
        "average_risk_score": round(average_risk, 2),
        "records": records
    }