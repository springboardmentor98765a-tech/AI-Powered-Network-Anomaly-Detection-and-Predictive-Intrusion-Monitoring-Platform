
from pathlib import Path

import joblib
import pandas as pd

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
X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace(
    [float("inf"), float("-inf")],
    float("nan"),
).fillna(0)

probabilities = model.predict_proba(X)
attack_index = list(model.classes_).index(1)
attack_probabilities = probabilities[:, attack_index]

labels = (
    data["original_label"]
    .astype(str)
    .str.strip()
)

print("=" * 65)
print("NETSHIELD AI - ATTACK TYPE ANALYSIS")
print("=" * 65)

for threshold in [0.10, 0.05]:
    print(f"\nThreshold: {threshold:.2f}")
    print("-" * 65)

    predictions = (
        attack_probabilities >= threshold
    ).astype(int)

    for label in sorted(labels.unique()):
        mask = labels == label
        count = int(mask.sum())
        detected = int(predictions[mask].sum())

        detection_rate = (
            detected / count * 100
            if count
            else 0
        )

        average_probability = (
            attack_probabilities[mask].mean() * 100
            if count
            else 0
        )

        if label.upper() == "BENIGN":
            print(
                f"{label}: {detected:,} false alerts "
                f"out of {count:,} benign flows "
                f"({detection_rate:.2f}%)"
            )
        else:
            print(
                f"{label}: detected {detected:,} "
                f"out of {count:,} "
                f"({detection_rate:.2f}% recall)"
            )

        print(
            f"  Average attack probability: "
            f"{average_probability:.2f}%"
        )

print("\nAttack type analysis completed.")
