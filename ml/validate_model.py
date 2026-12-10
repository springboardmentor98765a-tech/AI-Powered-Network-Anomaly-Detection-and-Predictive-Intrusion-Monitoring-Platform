
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    average_precision_score,
    roc_auc_score,
)

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_DIR / "ml" / "processed"
MODEL_DIR = PROJECT_DIR / "ml" / "models"

TRAIN_FILE = DATA_DIR / "validation_train.csv"
TEST_FILE = DATA_DIR / "validation_holdout.csv"

OUTPUT_MODEL = MODEL_DIR / "intrusion_model_validated.joblib"

print("=" * 60)
print("NETSHIELD AI - INDEPENDENT MODEL VALIDATION")
print("=" * 60)

print("\nLoading training data...")
train_data = pd.read_csv(TRAIN_FILE, low_memory=False)

print("Loading holdout test data...")
test_data = pd.read_csv(TEST_FILE, low_memory=False)

metadata_columns = [
    "target",
    "original_label",
    "source_file",
]

feature_columns = [
    column
    for column in train_data.columns
    if column not in metadata_columns
]

X_train = train_data[feature_columns].copy()
y_train = train_data["target"].astype(int)

X_test = test_data.reindex(
    columns=feature_columns,
    fill_value=0,
).copy()

y_test = test_data["target"].astype(int)

# Convert features to numeric and clean invalid values.
X_train = X_train.apply(pd.to_numeric, errors="coerce")
X_test = X_test.apply(pd.to_numeric, errors="coerce")

X_train = X_train.replace(
    [float("inf"), float("-inf")],
    float("nan"),
).fillna(0)

X_test = X_test.replace(
    [float("inf"), float("-inf")],
    float("nan"),
).fillna(0)

# Remove constant features using training data only.
non_constant_features = [
    column
    for column in X_train.columns
    if X_train[column].nunique(dropna=False) > 1
]

X_train = X_train[non_constant_features]
X_test = X_test[non_constant_features]

print(f"\nTraining rows: {len(X_train):,}")
print(f"Holdout rows: {len(X_test):,}")
print(f"Features used: {len(non_constant_features)}")

print("\nTraining Random Forest model...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    min_samples_leaf=2,
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=-1,
)

model.fit(X_train, y_train)

print("Training completed.")

print("\nPredicting holdout flows...")
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)

attack_class_index = list(model.classes_).index(1)
attack_probabilities = probabilities[:, attack_class_index]

print("\n" + "=" * 60)
print("INDEPENDENT HOLDOUT RESULTS")
print("=" * 60)

print(f"\nAccuracy: {accuracy_score(y_test, predictions):.4f}")
print(f"ROC-AUC: {roc_auc_score(y_test, attack_probabilities):.4f}")
print(
    "PR-AUC: "
    f"{average_precision_score(y_test, attack_probabilities):.4f}"
)

print("\nConfusion Matrix:")
print("Rows = actual, columns = predicted")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["BENIGN", "ATTACK"],
        zero_division=0,
    )
)

MODEL_DIR.mkdir(parents=True, exist_ok=True)

bundle = {
    "model": model,
    "feature_columns": non_constant_features,
    "model_type": "RandomForestClassifier",
    "dataset": "CIC-IDS2017",
    "target_classes": {
        "0": "BENIGN",
        "1": "ATTACK",
    },
    "validation_method": "Friday afternoon files held out",
    "training_files": train_data["source_file"].unique().tolist(),
    "holdout_files": test_data["source_file"].unique().tolist(),
}

joblib.dump(bundle, OUTPUT_MODEL)

print(f"\nValidation model saved to:")
print(OUTPUT_MODEL)

print("\nIndependent validation completed.")
