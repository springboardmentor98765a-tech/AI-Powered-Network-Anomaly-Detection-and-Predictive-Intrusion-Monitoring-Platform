
import pandas as pd
import numpy as np
import joblib

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

print("=" * 65)
print("NETSHIELD AI - MULTICLASS INTRUSION MODEL TRAINING")
print("=" * 65)

# Paths
TRAIN_PATH = Path("ml/processed/multiclass_train.csv")
TEST_PATH = Path("ml/processed/multiclass_test.csv")
MODEL_PATH = Path("ml/models/intrusion_multiclass.joblib")

# Load prepared datasets
print("\nLoading prepared datasets...")

train_df = pd.read_csv(TRAIN_PATH, low_memory=False)
test_df = pd.read_csv(TEST_PATH, low_memory=False)

target_column = "attack_category"

# Metadata and labels must not be used as model features
excluded_columns = {
    "attack_category",
    "original_label",
    "source_file",
    "Label",
    " label",
    " Label"
}

# Select numeric features only
candidate_features = [
    column
    for column in train_df.columns
    if column not in excluded_columns
    and pd.api.types.is_numeric_dtype(train_df[column])
]

print(f"Training rows: {len(train_df):,}")
print(f"Testing rows:  {len(test_df):,}")
print(f"Numeric candidate features: {len(candidate_features)}")

# Prepare feature matrices
X_train = train_df[candidate_features].copy()
X_test = test_df[candidate_features].copy()

y_train = train_df[target_column].astype(str)
y_test = test_df[target_column].astype(str)

# Convert invalid values to NaN and replace infinities
X_train = X_train.replace([np.inf, -np.inf], np.nan)
X_test = X_test.replace([np.inf, -np.inf], np.nan)

# Learn missing-value replacements from training data only
medians = X_train.median()
X_train = X_train.fillna(medians)
X_test = X_test.fillna(medians)

# Remove constant features using training data only
constant_columns = [
    column
    for column in X_train.columns
    if X_train[column].nunique(dropna=False) <= 1
]

X_train = X_train.drop(columns=constant_columns)
X_test = X_test.drop(columns=constant_columns)

feature_columns = list(X_train.columns)

print(f"Constant features removed: {len(constant_columns)}")
print(f"Final features: {len(feature_columns)}")

print("\nTraining class distribution:")
print(y_train.value_counts().to_string())

# Train multiclass Random Forest
print("\nTraining Random Forest...")
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=24,
    min_samples_leaf=2,
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Training completed.")

# Evaluate on test split
print("\nEvaluating test data...")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)
macro_f1 = f1_score(
    y_test,
    predictions,
    average="macro",
    zero_division=0
)

class_names = list(model.classes_)

print("\n" + "=" * 65)
print("MULTICLASS MODEL EVALUATION")
print("=" * 65)

print(f"Accuracy: {accuracy:.4f}")
print(f"Macro F1: {macro_f1:.4f}")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        labels=class_names,
        zero_division=0,
        digits=4
    )
)

print("\nConfusion Matrix:")
print("Rows = actual, columns = predicted")

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=class_names
)

print(pd.DataFrame(
    matrix,
    index=class_names,
    columns=class_names
).to_string())

# Save model and its feature information
bundle = {
    "model": model,
    "feature_columns": feature_columns,
    "class_names": class_names,
    "medians": medians[feature_columns].to_dict(),
    "model_type": "Multiclass Random Forest",
    "dataset": "CIC-IDS2017",
    "target_column": target_column,
    "accuracy": float(accuracy),
    "macro_f1": float(macro_f1)
}

joblib.dump(bundle, MODEL_PATH)

print("\nModel saved successfully:")
print(MODEL_PATH.resolve())

print("\nModel classes:")
print(class_names)

print("\nMulticlass training completed.")
