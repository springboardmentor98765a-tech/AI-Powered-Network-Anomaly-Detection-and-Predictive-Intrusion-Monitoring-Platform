
import os
import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)

from app.prediction.dataset import prepare

DATASET = "data/cic.csv"
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "intrusion_model.joblib")


def evaluate(name, model, X, y, threshold=0.5):
    probabilities = model.predict_proba(X)[:, 1]
    predictions = (probabilities >= threshold).astype(int)

    return {
        "name": name,
        "model": model,
        "probabilities": probabilities,
        "predictions": predictions,
        "accuracy": accuracy_score(y, predictions),
        "precision": precision_score(y, predictions, zero_division=0),
        "recall": recall_score(y, predictions, zero_division=0),
        "f1": f1_score(y, predictions, zero_division=0),
        "roc_auc": roc_auc_score(y, probabilities),
    }


def main():
    print("Preparing dataset...")
    data = prepare(DATASET)

    print("\nTraining rows:", len(data.X_train))
    print("Validation rows:", len(data.X_val))
    print("Test rows:", len(data.X_test))
    print("Features:", len(data.features))

    print("\nTraining label counts:")
    print(data.label_train.value_counts().to_string())

    # Random Forest
    print("\n[1/2] Training Random Forest...")

    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=24,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(data.X_train, data.y_train)

    # Gradient Boosting
    print("\n[2/2] Training HistGradientBoosting...")

    gb = HistGradientBoostingClassifier(
        max_iter=120,
        max_leaf_nodes=31,
        learning_rate=0.1,
        l2_regularization=1.0,
        random_state=42,
    )

    sample_weights = compute_sample_weight(
        class_weight="balanced",
        y=data.y_train,
    )
    gb.fit(data.X_train, data.y_train, sample_weight=sample_weights)

    # Compare using validation data only
    print("\n--- Validation comparison ---")

    results = [
        evaluate("Random Forest", rf, data.X_val, data.y_val),
        evaluate("HistGradientBoosting", gb, data.X_val, data.y_val),
    ]

    for result in results:
        print(f"\n{result['name']}")
        print(f"Accuracy:  {result['accuracy']:.4f}")
        print(f"Precision: {result['precision']:.4f}")
        print(f"Recall:    {result['recall']:.4f}")
        print(f"F1-score:  {result['f1']:.4f}")
        print(f"ROC-AUC:   {result['roc_auc']:.4f}")

    # Select the model with the best validation F1-score
    best = max(results, key=lambda item: item["f1"])
    print("\nSelected model:", best["name"])

    # Find a threshold using validation data only
    best_threshold = 0.5
    best_f1 = -1

    for threshold in np.arange(0.20, 0.81, 0.02):
        predictions = (
            best["probabilities"] >= threshold
        ).astype(int)

        score = f1_score(
            data.y_val,
            predictions,
            zero_division=0,
        )

        if score > best_f1:
            best_f1 = score
            best_threshold = float(threshold)

    print("Selected threshold:", round(best_threshold, 2))

    # Final evaluation on the untouched test set
    print("\n--- Final test evaluation ---")

    test_result = evaluate(
        best["name"],
        best["model"],
        data.X_test,
        data.y_test,
        best_threshold,
    )

    print(f"Accuracy:  {test_result['accuracy']:.4f}")
    print(f"Precision: {test_result['precision']:.4f}")
    print(f"Recall:    {test_result['recall']:.4f}")
    print(f"F1-score:  {test_result['f1']:.4f}")
    print(f"ROC-AUC:   {test_result['roc_auc']:.4f}")

    print("\nConfusion matrix:")
    print(confusion_matrix(
        data.y_test,
        test_result["predictions"],
    ))

    print("\nClassification report:")
    print(classification_report(
        data.y_test,
        test_result["predictions"],
        target_names=["Benign", "Attack"],
        zero_division=0,
    ))

    # Show results by original attack label
    print("\n--- Test results by original label ---")

    
    for label in data.label_test.unique():
        mask = (data.label_test == label).to_numpy()
        actual = test_result["predictions"][mask]
        
        if label == "Benign":
            correct_rate = np.mean(actual == 0)
        else:
             correct_rate = np.mean(actual == 1)
        print(
        f"{label}: "
        f"{int(mask.sum())} rows, "
        f"correct detection rate = {correct_rate:.4f}"
       )  

    # Random Forest feature importance
    print("\n--- Random Forest feature importance (top 15) ---")

    importance = sorted(
        zip(data.features, rf.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )

    for feature, score in importance[:15]:
        print(f"{feature:<25} {score:.6f}")

    # Save selected model and its configuration
    os.makedirs(MODEL_DIR, exist_ok=True)

    bundle = {
        "model": best["model"],
        "model_name": best["name"],
        "features": data.features,
        "threshold": best_threshold,
        "classes": ["Benign", "Attack"],
    }

    joblib.dump(bundle, MODEL_PATH)

    print("\nModel saved successfully:")
    print(MODEL_PATH)


if __name__ == "__main__":
    main()
