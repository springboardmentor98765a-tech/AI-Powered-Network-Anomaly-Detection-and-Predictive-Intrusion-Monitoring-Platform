"""
NetShield AI - Module 4
Attack Probability Analysis

Memory-efficient incremental Logistic Regression training
using CIC-IDS2017 binary samples.
"""

from pathlib import Path
import json
import gc

import numpy as np
import pandas as pd
import joblib

from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
    log_loss,
)

# ---------------------------------------------------------
# PATHS
# ---------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = Path(
    r"D:\Infosys Project\NetShield-AI-Module1"
    r"\datasets\CIC-IDS2017\processed\module4_samples"
)

TRAIN_FILE = DATA_DIR / "module4_train_sample.csv"
TEST_FILE = DATA_DIR / "module4_test_sample.csv"

OUTPUT_DIR = PROJECT_ROOT / "backend" / "artifacts" / "module4"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = OUTPUT_DIR / "attack_probability_model.joblib"
METRICS_FILE = OUTPUT_DIR / "model_metrics.json"

CHUNK_SIZE = 5_000
EPOCHS = 3

# ---------------------------------------------------------
# DATA CLEANING
# ---------------------------------------------------------


def clean_chunk(chunk, feature_columns):
    """Clean numeric features and remove invalid rows."""

    chunk = chunk.copy()

    X = chunk[feature_columns]
    y = chunk["target"]

    X = X.replace([np.inf, -np.inf], np.nan)

    # CIC-IDS2017 has a small number of invalid rate values.
    # Remove affected rows rather than allowing NaN into SGD.
    valid = X.notna().all(axis=1) & y.notna()

    X = X.loc[valid].astype(np.float64)
    y = y.loc[valid].astype(np.int32)

    return X, y


def read_chunks(file, feature_columns):
    """Yield cleaned feature and target batches."""

    for chunk in pd.read_csv(file, chunksize=CHUNK_SIZE):
        X, y = clean_chunk(chunk, feature_columns)

        if len(X) > 0:
            yield X, y

        del chunk


# ---------------------------------------------------------
# TRAINING
# ---------------------------------------------------------


def main():

    print("=" * 60)
    print("NETSHIELD AI - MODULE 4 MODEL TRAINING")
    print("=" * 60)

    if not TRAIN_FILE.exists():
        raise FileNotFoundError(TRAIN_FILE)

    if not TEST_FILE.exists():
        raise FileNotFoundError(TEST_FILE)

    header = pd.read_csv(TRAIN_FILE, nrows=0)

    feature_columns = [
        column for column in header.columns
        if column != "target"
    ]

    print(f"Features: {len(feature_columns)}")
    print(f"Training file: {TRAIN_FILE}")
    print(f"Test file: {TEST_FILE}")

    # -----------------------------------------------------
    # PASS 1: FIT SCALER
    # -----------------------------------------------------

    print("\n[1/4] Fitting feature scaler...")

    scaler = StandardScaler()

    scaler_rows = 0

    for X, y in read_chunks(TRAIN_FILE, feature_columns):
        scaler.partial_fit(X)
        scaler_rows += len(X)

        print(f"Scaler processed: {scaler_rows:,} rows")

        del X, y
        gc.collect()

    print(f"Scaler fitted on {scaler_rows:,} rows.")

    # -----------------------------------------------------
    # CREATE MODEL
    # -----------------------------------------------------

    model = SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=0.0001,
        max_iter=1,
        tol=None,
        class_weight={0: 0.60, 1: 2.97},
        random_state=42,
    )

    classes = np.array([0, 1])
    first_batch = True

    # -----------------------------------------------------
    # PASS 2: TRAIN MODEL
    # -----------------------------------------------------

    print("\n[2/4] Training incremental Logistic Regression...")

    for epoch in range(EPOCHS):

        rows_processed = 0

        for X, y in read_chunks(TRAIN_FILE, feature_columns):

            X_scaled = scaler.transform(X)

            if first_batch:
                model.partial_fit(
                    X_scaled,
                    y,
                    classes=classes
                )
                first_batch = False
            else:
                model.partial_fit(X_scaled, y)

            rows_processed += len(X)

            if rows_processed % 20_000 < CHUNK_SIZE:
                print(
                    f"Epoch {epoch + 1}/{EPOCHS}: "
                    f"{rows_processed:,} rows processed"
                )

            del X, y, X_scaled
            gc.collect()

        print(
            f"Epoch {epoch + 1} completed: "
            f"{rows_processed:,} rows"
        )

    # -----------------------------------------------------
    # PASS 3: EVALUATION
    # -----------------------------------------------------

    print("\n[3/4] Evaluating on test data...")

    y_true_all = []
    y_pred_all = []
    probabilities_all = []

    test_rows = 0

    for X, y in read_chunks(TEST_FILE, feature_columns):

        X_scaled = scaler.transform(X)

        predictions = model.predict(X_scaled)
        probabilities = model.predict_proba(X_scaled)[:, 1]

        y_true_all.extend(y.tolist())
        y_pred_all.extend(predictions.tolist())
        probabilities_all.extend(probabilities.tolist())

        test_rows += len(X)

        print(f"Evaluated: {test_rows:,} rows")

        del X, y, X_scaled, predictions, probabilities
        gc.collect()

    y_true_all = np.array(y_true_all)
    y_pred_all = np.array(y_pred_all)
    probabilities_all = np.array(probabilities_all)

    # -----------------------------------------------------
    # METRICS
    # -----------------------------------------------------

    metrics = {
        "model_name": "SGD Logistic Regression",
        "dataset": "CIC-IDS2017",
        "task": "Binary Attack Classification",
        "features": len(feature_columns),
        "training_rows": int(scaler_rows),
        "testing_rows": int(test_rows),
        "epochs": EPOCHS,
        "accuracy": float(
            accuracy_score(y_true_all, y_pred_all)
        ),
        "precision": float(
            precision_score(
                y_true_all,
                y_pred_all,
                zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y_true_all,
                y_pred_all,
                zero_division=0
            )
        ),
        "f1_score": float(
            f1_score(
                y_true_all,
                y_pred_all,
                zero_division=0
            )
        ),
        "roc_auc": float(
            roc_auc_score(
                y_true_all,
                probabilities_all
            )
        ),
        "log_loss": float(
            log_loss(
                y_true_all,
                probabilities_all,
                labels=[0, 1]
            )
        ),
        "confusion_matrix": confusion_matrix(
            y_true_all,
            y_pred_all
        ).tolist(),
        "classification_report": classification_report(
            y_true_all,
            y_pred_all,
            target_names=["BENIGN", "ATTACK"],
            zero_division=0,
            output_dict=True,
        ),
    }

    # -----------------------------------------------------
    # SAVE MODEL
    # -----------------------------------------------------

    print("\n[4/4] Saving model and evaluation metrics...")

    artifact = {
        "model": model,
        "scaler": scaler,
        "feature_columns": feature_columns,
        "model_name": "SGD Logistic Regression",
        "threshold": 0.5,
    }

    joblib.dump(artifact, MODEL_FILE)

    with open(METRICS_FILE, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    # -----------------------------------------------------
    # RESULTS
    # -----------------------------------------------------

    print("\n" + "=" * 60)
    print("MODEL EVALUATION RESULTS")
    print("=" * 60)

    print(f"Accuracy : {metrics['accuracy']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall   : {metrics['recall']:.4f}")
    print(f"F1-score : {metrics['f1_score']:.4f}")
    print(f"ROC-AUC  : {metrics['roc_auc']:.4f}")
    print(f"Log Loss : {metrics['log_loss']:.4f}")

    print("\nConfusion Matrix:")
    print(metrics["confusion_matrix"])

    print("\nClassification Report:")
    print(
        classification_report(
            y_true_all,
            y_pred_all,
            target_names=["BENIGN", "ATTACK"],
            zero_division=0,
        )
    )

    print(f"\nModel saved: {MODEL_FILE}")
    print(f"Metrics saved: {METRICS_FILE}")

    print("\nTraining completed successfully!")


if __name__ == "__main__":
    main()