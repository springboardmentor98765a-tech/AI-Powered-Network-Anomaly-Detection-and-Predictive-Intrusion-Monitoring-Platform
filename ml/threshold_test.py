
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

PROJECT_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = (
    PROJECT_DIR
    / "ml"
    / "models"
    / "intrusion_model_validated.joblib"
)

TEST_FILE = (
    PROJECT_DIR
    / "ml"
    / "processed"
    / "validation_holdout.csv"
)

bundle = joblib.load(MODEL_FILE)
model = bundle["model"]
features = bundle["feature_columns"]

data = pd.read_csv(TEST_FILE, low_memory=False)

X = data.reindex(columns=features, fill_value=0)
y = data["target"].astype(int)

X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace(
    [float("inf"), float("-inf")],
    float("nan"),
).fillna(0)

probabilities = model.predict_proba(X)
attack_index = list(model.classes_).index(1)
attack_probabilities = probabilities[:, attack_index]

print("=" * 65)
print("NETSHIELD AI - EXPLORATORY THRESHOLD ANALYSIS")
print("=" * 65)

for threshold in [0.50, 0.30, 0.20, 0.10, 0.05]:
    predictions = (
        attack_probabilities >= threshold
    ).astype(int)

    precision = precision_score(
        y,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        y,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        y,
        predictions,
        zero_division=0,
    )

    matrix = confusion_matrix(y, predictions)

    tn, fp, fn, tp = matrix.ravel()

    print(f"\nThreshold: {threshold:.2f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1-score:  {f1:.4f}")
    print(f"False positives: {fp:,}")
    print(f"Missed attacks: {fn:,}")
    print(f"Detected attacks: {tp:,}")

print("\nThreshold analysis completed.")
