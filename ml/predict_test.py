
from pathlib import Path

import joblib
import pandas as pd

PROJECT_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = PROJECT_DIR / "ml" / "models" / "intrusion_model.joblib"
DATA_FILE = (
    PROJECT_DIR
    / "ml"
    / "processed"
    / "training_sample.csv"
)

bundle = joblib.load(MODEL_FILE)
model = bundle["model"]
features = bundle["feature_columns"]

print("Loading test flow data...")
data = pd.read_csv(DATA_FILE, low_memory=False)

# Use one row from the prepared CIC-IDS2017 sample.
row = data.iloc[[0]].copy()

# Keep only the model's expected input features and order.
X = row[features].copy()

# Clean invalid numeric values.
X = X.replace([float("inf"), float("-inf")], float("nan"))
X = X.fillna(0)

prediction = int(model.predict(X)[0])
probabilities = model.predict_proba(X)[0]

attack_probability = float(probabilities[1]) * 100

result = "ATTACK" if prediction == 1 else "BENIGN"

print("\nPrediction test completed.")
print(f"Actual label: {int(row['target'].iloc[0])}")
print(f"Predicted label: {prediction}")
print(f"Prediction: {result}")
print(f"Estimated attack probability: {attack_probability:.2f}%")
