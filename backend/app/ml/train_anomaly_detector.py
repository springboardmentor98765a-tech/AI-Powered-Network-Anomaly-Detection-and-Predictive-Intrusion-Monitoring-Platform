import json
import time
from pathlib import Path
from datetime import datetime, timezone

import joblib
import numpy as np

from sklearn.ensemble import IsolationForest

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

from .features import FEATURE_COLUMNS, RANDOM_STATE
from .prepare_training_data import prepare_training_data


# ==========================================
# ARTIFACT CONFIGURATION
# ==========================================

BACKEND_DIR = Path(__file__).resolve().parents[2]

ARTIFACT_DIR = BACKEND_DIR / "ml_artifacts"

MODEL_PATH = ARTIFACT_DIR / "isolation_forest.joblib"

METRICS_PATH = ARTIFACT_DIR / "anomaly_metrics.json"


# ==========================================
# ANOMALY DETECTION TRAINING
# ==========================================

def train_anomaly_detector():

    print("=" * 60)
    print("NETSHIELD AI - ISOLATION FOREST TRAINING")
    print("=" * 60)

    X_train, X_test, y_train, y_test = (
        prepare_training_data()
    )

    # Train only on normal network traffic

    normal_mask = y_train.str.lower().isin(
        ["benign", "normal"]
    )

    X_normal = X_train.loc[normal_mask]

    if X_normal.empty:
        raise ValueError(
            "No normal traffic available for training."
        )

    print("\nNormal training records:", len(X_normal))
    print("Testing records:", len(X_test))
    print("Input features:", len(FEATURE_COLUMNS))

    # ==========================================
    # MODEL CONFIGURATION
    # ==========================================

    model = IsolationForest(
        n_estimators=100,
        contamination=0.01,
        max_samples=256,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    print("\nTraining Isolation Forest...")

    start_time = time.perf_counter()

    model.fit(X_normal)

    training_time = time.perf_counter() - start_time

    print(f"Training time: {training_time:.2f} seconds")

    # ==========================================
    # MODEL EVALUATION
    # ==========================================

    print("\nEvaluating anomaly detection model...")

    raw_predictions = model.predict(X_test)

    # Isolation Forest:
    #  1 = Normal
    # -1 = Anomaly

    predictions = np.where(
        raw_predictions == -1,
        1,
        0
    )

    actual = (
        ~y_test.str.lower().isin(
            ["benign", "normal"]
        )
    ).astype(int).to_numpy()

    accuracy = accuracy_score(actual, predictions)

    precision = precision_score(
        actual,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        actual,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        actual,
        predictions,
        zero_division=0
    )

    matrix = confusion_matrix(
        actual,
        predictions,
        labels=[0, 1]
    )

    tn, fp, fn, tp = matrix.ravel()

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) else 0
    )

    # ==========================================
    # EVALUATION RESULTS
    # ==========================================

    print("\n" + "=" * 60)
    print("ANOMALY DETECTION RESULTS")
    print("=" * 60)

    print(f"Accuracy: {accuracy * 100:.4f}%")
    print(f"Precision: {precision * 100:.4f}%")
    print(f"Recall: {recall * 100:.4f}%")
    print(f"F1 Score: {f1 * 100:.4f}%")

    print(
        f"False Positive Rate: "
        f"{false_positive_rate * 100:.4f}%"
    )

    print("\nConfusion Matrix:")
    print(matrix)

    print("\nCorrectly identified normal traffic:", tn)
    print("Normal traffic flagged as anomaly:", fp)
    print("Attacks missed:", fn)
    print("Attacks detected as anomalies:", tp)

    # ==========================================
    # SAVE MODEL AND METRICS
    # ==========================================

    ARTIFACT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    metrics = {
        "model_name": "Isolation Forest",
        "learning_type": "Unsupervised",
        "dataset": "CIC-IDS2018",
        "training_records": len(X_normal),
        "testing_records": len(X_test),
        "feature_count": len(FEATURE_COLUMNS),
        "feature_columns": FEATURE_COLUMNS,
        "n_estimators": 100,
        "contamination": 0.01,
        "training_time_seconds": round(
            training_time, 4
        ),
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "false_positive_rate": float(
            false_positive_rate
        ),
        "confusion_matrix": matrix.tolist(),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "trained_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    joblib.dump(model, MODEL_PATH)

    with METRICS_PATH.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4
        )

    print("\nSaved anomaly detection model:")
    print(MODEL_PATH)

    print("\nSaved evaluation metrics:")
    print(METRICS_PATH)

    print("\n" + "=" * 60)
    print("ISOLATION FOREST TRAINING COMPLETED")
    print("=" * 60)

    return metrics


if __name__ == "__main__":

    train_anomaly_detector()