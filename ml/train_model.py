
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
)

PROJECT_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = (
    PROJECT_DIR
    / "ml"
    / "processed"
    / "training_sample.csv"
)

MODEL_DIR = PROJECT_DIR / "ml" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "intrusion_model.joblib"

print("=" * 60)
print("NETSHIELD AI - TRAINING INTRUSION DETECTION MODEL")
print("=" * 60)

print("\nLoading training sample...")

data = pd.read_csv(DATA_FILE, low_memory=False)

data.columns = data.columns.str.strip()
data = data.loc[:, ~data.columns.duplicated()]

if "target" not in data.columns:
    raise ValueError("Target column is missing.")

y = data["target"].astype(int)
X = data.drop(columns=["target"])

# Ensure all features are numeric.
X = X.apply(pd.to_numeric, errors="coerce")

# Replace infinite values and missing values.
X = X.replace([np.inf, -np.inf], np.nan)
X = X.fillna(0)

# Remove columns that contain no useful variation.
constant_columns = [
    column
    for column in X.columns
    if X[column].nunique(dropna=False) <= 1
]

if constant_columns:
    X = X.drop(columns=constant_columns)

print(f"Rows: {len(X):,}")
print(f"Features: {len(X.columns)}")
print(f"Removed constant columns: {len(constant_columns)}")

print("\nSplitting data into training and testing sets...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y,
)

print(f"Training rows: {len(X_train):,}")
print(f"Testing rows: {len(X_test):,}")

print("\nTraining Random Forest...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    min_samples_leaf=2,
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=-1,
)

model.fit(X_train, y_train)

print("\nEvaluating model...")

predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

accuracy = accuracy_score(y_test, predictions)
roc_auc = roc_auc_score(y_test, probabilities)
pr_auc = average_precision_score(y_test, probabilities)

print("\n" + "=" * 60)
print("MODEL EVALUATION")
print("=" * 60)

print(f"Accuracy: {accuracy:.4f}")
print(f"ROC-AUC: {roc_auc:.4f}")
print(f"PR-AUC: {pr_auc:.4f}")

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["BENIGN", "ATTACK"],
        digits=4,
    )
)

# Save model and feature information together.
model_bundle = {
    "model": model,
    "feature_columns": list(X.columns),
    "model_type": "RandomForestClassifier",
    "target_classes": {
        "0": "BENIGN",
        "1": "ATTACK",
    },
    "dataset": "CIC-IDS2017",
}

joblib.dump(model_bundle, MODEL_FILE)

print("\nModel saved successfully:")
print(MODEL_FILE)

print("\nTraining completed.")
