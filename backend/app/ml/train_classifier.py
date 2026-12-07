import json
import time
from pathlib import Path
from datetime import datetime, timezone

import joblib
import sklearn

from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

from .features import (
    FEATURE_COLUMNS,
    RANDOM_STATE
)

from .prepare_training_data import (
    prepare_training_data
)


# ==========================================
# MODEL ARTIFACT CONFIGURATION
# ==========================================

BACKEND_DIR = Path(__file__).resolve().parents[2]

ARTIFACT_DIR = BACKEND_DIR / "ml_artifacts"

MODEL_PATH = ARTIFACT_DIR / "random_forest.joblib"

METRICS_PATH = ARTIFACT_DIR / "classifier_metrics.json"


# ==========================================
# RANDOM FOREST TRAINING
# ==========================================

def train_classifier():

    print("=" * 60)
    print("NETSHIELD AI - RANDOM FOREST TRAINING")
    print("=" * 60)

    ARTIFACT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Prepare training and testing data

    X_train, X_test, y_train, y_test = (
        prepare_training_data()
    )

    print("\nInitializing Random Forest classifier...")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=2,
        min_samples_leaf=1,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    # Train the model

    print("\nTraining model...")

    start_time = time.perf_counter()

    model.fit(
        X_train,
        y_train
    )

    training_time = (
        time.perf_counter() - start_time
    )

    print("Model training completed.")

    print(
        f"Training time: {training_time:.2f} seconds"
    )

    # Evaluate the model

    print("\nEvaluating model...")

    prediction_start = time.perf_counter()

    predictions = model.predict(X_test)

    prediction_time = (
        time.perf_counter() - prediction_start
    )

    labels = model.classes_.tolist()

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    balanced_accuracy = balanced_accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    macro_f1 = f1_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0
    )

    report = classification_report(
        y_test,
        predictions,
        labels=labels,
        output_dict=True,
        zero_division=0
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=labels
    )

    # Feature importance

    feature_importance = sorted(
        [
            {
                "feature": feature,
                "importance": float(importance)
            }
            for feature, importance in zip(
                FEATURE_COLUMNS,
                model.feature_importances_
            )
        ],
        key=lambda item: item["importance"],
        reverse=True
    )

    # Prepare evaluation metrics

    metrics = {
        "model_name": "Random Forest",
        "model_version": "1.0",
        "model_status": "TRAINED",

        "dataset": "CIC-IDS2018",

        "trained_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "sklearn_version": sklearn.__version__,

        "training_records": len(X_train),
        "testing_records": len(X_test),

        "feature_count": len(FEATURE_COLUMNS),
        "features": FEATURE_COLUMNS,

        "classes": labels,

        "accuracy": float(accuracy),
        "balanced_accuracy": float(balanced_accuracy),
        "precision_weighted": float(precision),
        "recall_weighted": float(recall),
        "f1_weighted": float(f1),
        "f1_macro": float(macro_f1),

        "training_time_seconds": round(
            training_time,
            4
        ),

        "prediction_time_seconds": round(
            prediction_time,
            4
        ),

        "classification_report": report,

        "confusion_matrix": matrix.tolist(),

        "feature_importance": feature_importance,

        "limitations": [
            "Evaluated on a historical dataset only.",
            "FTP-BruteForce has limited unique examples.",
            "Supports three learned traffic classes.",
            "Live network performance is not yet validated.",
            "Model probabilities are not calibrated."
        ]
    }

    # Save trained model

    joblib.dump(
        model,
        MODEL_PATH,
        compress=3
    )

    # Save evaluation metrics

    with METRICS_PATH.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4
        )

    # Display evaluation results

    print("\n" + "=" * 60)
    print("MODEL EVALUATION RESULTS")
    print("=" * 60)

    print(f"Accuracy: {accuracy * 100:.4f}%")

    print(
        f"Balanced Accuracy: "
        f"{balanced_accuracy * 100:.4f}%"
    )

    print(f"Weighted Precision: {precision * 100:.4f}%")
    print(f"Weighted Recall: {recall * 100:.4f}%")
    print(f"Weighted F1 Score: {f1 * 100:.4f}%")
    print(f"Macro F1 Score: {macro_f1 * 100:.4f}%")

    print("\nClassification Report:\n")

    print(
        classification_report(
            y_test,
            predictions,
            labels=labels,
            zero_division=0
        )
    )

    print("Confusion Matrix:")

    print("Class order:", labels)

    print(matrix)

    print("\nTop 10 Important Features:")

    for item in feature_importance[:10]:

        print(
            f"{item['feature']}: "
            f"{item['importance']:.6f}"
        )

    print("\nSaved model:")
    print(MODEL_PATH)

    print("\nSaved evaluation metrics:")
    print(METRICS_PATH)

    print("\n" + "=" * 60)
    print("RANDOM FOREST TRAINING COMPLETED")
    print("=" * 60)

    return metrics


if __name__ == "__main__":

    train_classifier()