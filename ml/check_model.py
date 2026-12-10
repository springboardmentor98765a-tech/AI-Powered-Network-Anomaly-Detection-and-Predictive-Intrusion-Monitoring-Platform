
from pathlib import Path

import joblib

PROJECT_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = (
    PROJECT_DIR
    / "ml"
    / "models"
    / "intrusion_model.joblib"
)

print("=" * 60)
print("NETSHIELD AI - SAVED MODEL CHECK")
print("=" * 60)

if not MODEL_FILE.exists():
    raise FileNotFoundError(f"Model not found: {MODEL_FILE}")

bundle = joblib.load(MODEL_FILE)

model = bundle["model"]
features = bundle["feature_columns"]

print("\nModel loaded successfully.")
print(f"Model type: {bundle['model_type']}")
print(f"Dataset: {bundle['dataset']}")
print(f"Expected features: {len(features)}")

print("\nFirst 15 expected features:")
for feature in features[:15]:
    print("-", feature)

print("\nTarget classes:")
print(bundle["target_classes"])

print("\nModel check completed.")
