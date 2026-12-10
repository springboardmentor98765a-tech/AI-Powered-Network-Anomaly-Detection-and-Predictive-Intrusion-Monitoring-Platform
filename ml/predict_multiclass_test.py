
import pandas as pd
import numpy as np
import joblib

from pathlib import Path

MODEL_PATH = Path("ml/models/intrusion_multiclass.joblib")
TEST_PATH = Path("ml/processed/multiclass_test.csv")

bundle = joblib.load(MODEL_PATH)

model = bundle["model"]
features = bundle["feature_columns"]
medians = bundle["medians"]

data = pd.read_csv(TEST_PATH, low_memory=False)

print("=" * 70)
print("NETSHIELD AI - ONE SAMPLE PER ATTACK CATEGORY")
print("=" * 70)

print(
    f"{'ACTUAL CATEGORY':<18}"
    f"{'PREDICTED CATEGORY':<18}"
    f"{'CONFIDENCE':>12}"
    f"{'RESULT':>12}"
)
print("-" * 70)

for category, group in data.groupby("attack_category"):
    row = group.sample(n=1, random_state=42)

    X = row.reindex(columns=features)
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(pd.Series(medians))

    predicted = model.predict(X)[0]
    probabilities = model.predict_proba(X)[0]

    confidence = float(np.max(probabilities)) * 100
    actual = category

    result = "PASS" if actual == predicted else "CHECK"

    print(
        f"{actual:<18}"
        f"{predicted:<18}"
        f"{confidence:>11.2f}%"
        f"{result:>12}"
    )

print("\nCategory prediction test completed.")
