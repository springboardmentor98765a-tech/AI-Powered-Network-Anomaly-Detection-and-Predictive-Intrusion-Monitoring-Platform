from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from app.risk_engine import categorize_risk
from .features import FEATURE_COLUMNS
from .prediction_engine import predict_network_flows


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

    risk_level = categorize_risk(risk_score)

    return {
        "attack_probability": round(attack_probability, 4),
        "risk_score": risk_score,
        "risk_level": risk_level
    }


def run_historical_detection(
    limit: int = 100,
    offset: int = 0
):

    parquet_path = BACKEND_DIR / "data" / "processed" / "historical_ai.parquet"

    if parquet_path.exists():
        import pyarrow.parquet as pq

        parquet = pq.ParquetFile(parquet_path)
        frames = []
        remaining = limit
        position = 0

        for i in range(parquet.num_row_groups):
            size = parquet.metadata.row_group(i).num_rows

            if position + size <= offset:
                position += size
                continue

            for batch in parquet.iter_batches(
                batch_size=8192, row_groups=[i],
                columns=FEATURE_COLUMNS + ["Timestamp", "Label"],
                use_threads=False,
            ):
                count = batch.num_rows
                if position + count <= offset:
                    position += count
                    continue
                start = max(0, offset - position)
                selected = batch.slice(start, remaining)
                frames.append(selected.to_pandas())
                remaining -= selected.num_rows
                position += count
                if remaining <= 0:
                    break
            if remaining <= 0:
                break

        df = (
            pd.concat(frames, ignore_index=True)
            if frames else
            pd.DataFrame(columns=FEATURE_COLUMNS + ["Timestamp", "Label"])
        )

    elif DATASET_PATH.exists():
        df = pd.read_csv(
            DATASET_PATH,
            usecols=FEATURE_COLUMNS + ["Timestamp", "Label"],
            skiprows=range(1, offset + 1),
            nrows=limit,
            low_memory=False
        )

    else:
        raise FileNotFoundError("Historical dataset not found.")

    for column in FEATURE_COLUMNS:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    df = df.replace([np.inf, -np.inf], np.nan)

    records = []

    classification_counts = Counter()

    risk_counts = Counter()

    valid = df.dropna(subset=FEATURE_COLUMNS)
    skipped = len(df) - len(valid)

    predictions = predict_network_flows(
        valid[FEATURE_COLUMNS]
    )

    for (index, row), result in zip(
        valid.iterrows(), predictions
    ):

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