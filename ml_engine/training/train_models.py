"""ML Training and Evaluation Pipeline for NetShield AI.

Trains:
  - Unsupervised Isolation Forest (fit strictly on BENIGN training traffic)
    on both live-compatible (28 features) and full CICIDS2017 feature sets.
  - Supervised classifiers: Random Forest, Decision Tree, Logistic Regression,
    Calibrated Linear SVM, KNN, and XGBoost.
Computes actual metrics (Accuracy, Precision, Recall, F1-score, ROC-AUC,
Confusion Matrix, False Positive Rate, Detection Rate) on the held-out
stratified test split and persists all models with Joblib.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.neighbors import KNeighborsClassifier
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

BASE_DIR = Path(__file__).resolve().parents[1]
PROCESSED_DIR = BASE_DIR / "data" / "processed"
MODELS_DIR = BASE_DIR / "models"
EVAL_DIR = BASE_DIR / "evaluation"


def compute_binary_rates(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, float]:
    """Compute Detection Rate (TPR) and False Positive Rate (FPR) from confusion matrix."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    tpr = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    return {
        "confusion_matrix": cm.tolist(),
        "false_positive_rate": round(fpr, 6),
        "detection_rate": round(tpr, 6),
    }


def evaluate_binary_classifier(
    name: str,
    model_type: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray | None,
    train_seconds: float,
    notes: str = "",
) -> Dict[str, Any]:
    """Compute comprehensive binary evaluation dictionary."""
    rates = compute_binary_rates(y_true, y_pred)
    roc_auc = None
    if y_score is not None:
        try:
            roc_auc = round(float(roc_auc_score(y_true, y_score)), 6)
        except ValueError:
            roc_auc = None

    return {
        "model_name": name,
        "model_type": model_type,
        "task": "binary_benign_vs_attack",
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": roc_auc,
        "false_positive_rate": rates["false_positive_rate"],
        "detection_rate": rates["detection_rate"],
        "confusion_matrix": rates["confusion_matrix"],
        "train_seconds": round(train_seconds, 2),
        "notes": notes,
    }


def stratified_subsample(
    X: np.ndarray, y: np.ndarray, max_samples: int, seed: int = 42
) -> tuple[np.ndarray, np.ndarray]:
    """Take a stratified subsample for algorithms with quadratic inference cost (KNN)."""
    if len(X) <= max_samples:
        return X, y
    splitter = StratifiedShuffleSplit(n_splits=1, train_size=max_samples, random_state=seed)
    idx, _ = next(splitter.split(X, y))
    return X[idx], y[idx]


def train_and_evaluate() -> Dict[str, Any]:
    """Run full training and evaluation pipeline."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    EVAL_DIR.mkdir(parents=True, exist_ok=True)

    splits = np.load(PROCESSED_DIR / "dataset_splits.npz")
    with open(MODELS_DIR / "feature_metadata.json", "r", encoding="utf-8") as f:
        metadata = json.load(f)
    label_encoder = joblib.load(MODELS_DIR / "label_encoder.joblib")

    X_train_full = splits["X_train_full"]
    X_test_full = splits["X_test_full"]
    X_train_live = splits["X_train_live"]
    X_test_live = splits["X_test_live"]
    y_train_bin = splits["y_train_bin"]
    y_test_bin = splits["y_test_bin"]
    y_train_multi = splits["y_train_multi"]
    y_test_multi = splits["y_test_multi"]

    results: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # 1. UNSUPERVISED ANOMALY DETECTION: ISOLATION FOREST (BENIGN ONLY)
    # ------------------------------------------------------------------
    benign_mask = y_train_bin == 0

    # 1a. Live-Compatible Isolation Forest (28 TShark-aligned features)
    t0 = time.perf_counter()
    X_benign_live = X_train_live[benign_mask]
    if len(X_benign_live) > 150_000:
        rng = np.random.default_rng(42)
        sample_idx = rng.choice(len(X_benign_live), size=150_000, replace=False)
        X_benign_live_fit = X_benign_live[sample_idx]
    else:
        X_benign_live_fit = X_benign_live

    iso_live = IsolationForest(
        n_estimators=150,
        max_samples=512,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso_live.fit(X_benign_live_fit)
    t_live = time.perf_counter() - t0

    raw_live_scores = -iso_live.decision_function(X_test_live)
    iso_live_pred = (iso_live.predict(X_test_live) == -1).astype(np.int64)
    results.append(
        evaluate_binary_classifier(
            name="Isolation Forest (Live 28-Feature)",
            model_type="unsupervised_anomaly",
            y_true=y_test_bin,
            y_pred=iso_live_pred,
            y_score=raw_live_scores,
            train_seconds=t_live,
            notes=f"Fit exclusively on {len(X_benign_live_fit):,} BENIGN training flows (28 live-extractable features).",
        )
    )
    joblib.dump(iso_live, MODELS_DIR / "isolation_forest_live.joblib")

    # 1b. Full-Feature Isolation Forest (78 CICIDS2017 features)
    t0 = time.perf_counter()
    X_benign_full = X_train_full[benign_mask]
    if len(X_benign_full) > 150_000:
        rng = np.random.default_rng(42)
        sample_idx = rng.choice(len(X_benign_full), size=150_000, replace=False)
        X_benign_full_fit = X_benign_full[sample_idx]
    else:
        X_benign_full_fit = X_benign_full

    iso_full = IsolationForest(
        n_estimators=150,
        max_samples=512,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso_full.fit(X_benign_full_fit)
    t_full = time.perf_counter() - t0

    raw_full_scores = -iso_full.decision_function(X_test_full)
    iso_full_pred = (iso_full.predict(X_test_full) == -1).astype(np.int64)
    results.append(
        evaluate_binary_classifier(
            name="Isolation Forest (Full 78-Feature)",
            model_type="unsupervised_anomaly",
            y_true=y_test_bin,
            y_pred=iso_full_pred,
            y_score=raw_full_scores,
            train_seconds=t_full,
            notes=f"Fit exclusively on {len(X_benign_full_fit):,} BENIGN training flows (all 78 CICIDS2017 features).",
        )
    )
    joblib.dump(iso_full, MODELS_DIR / "isolation_forest_full.joblib")

    # ------------------------------------------------------------------
    # 2. SUPERVISED BINARY & MULTICLASS MODELS (BASELINE & COMPARISON)
    # ------------------------------------------------------------------
    n_neg = int((y_train_bin == 0).sum())
    n_pos = int((y_train_bin == 1).sum())
    scale_pos_weight = float(n_neg / max(1, n_pos))

    supervised_configs = [
        (
            "Decision Tree",
            "decision_tree.joblib",
            DecisionTreeClassifier(max_depth=18, class_weight="balanced", random_state=42),
            X_train_full,
            y_train_bin,
            X_test_full,
            y_test_bin,
            "Full training split with balanced class weights.",
        ),
        (
            "Random Forest",
            "random_forest.joblib",
            RandomForestClassifier(
                n_estimators=120,
                max_depth=22,
                class_weight="balanced_subsample",
                random_state=42,
                n_jobs=-1,
            ),
            X_train_full,
            y_train_bin,
            X_test_full,
            y_test_bin,
            "Full training split with balanced_subsample class weights.",
        ),
        (
            "Logistic Regression",
            "logistic_regression.joblib",
            LogisticRegression(
                max_iter=500,
                class_weight="balanced",
                random_state=42,
            ),
            X_train_full,
            y_train_bin,
            X_test_full,
            y_test_bin,
            "L2-regularized linear baseline with balanced class weights.",
        ),
        (
            "SVM (Calibrated LinearSVC)",
            "svm_linear.joblib",
            CalibratedClassifierCV(
                LinearSVC(dual=False, class_weight="balanced", random_state=42, max_iter=500),
                cv=3,
            ),
            *stratified_subsample(X_train_full, y_train_bin, max_samples=100_000),
            X_test_full,
            y_test_bin,
            "Calibrated primal LinearSVC (dual=False) fit on 100,000 stratified training flows.",
        ),
        (
            "XGBoost",
            "xgboost_binary.joblib",
            XGBClassifier(
                n_estimators=150,
                max_depth=8,
                learning_rate=0.1,
                scale_pos_weight=scale_pos_weight,
                eval_metric="logloss",
                tree_method="hist",
                random_state=42,
                n_jobs=-1,
            ),
            X_train_full,
            y_train_bin,
            X_test_full,
            y_test_bin,
            f"Histogram gradient boosted trees (scale_pos_weight={scale_pos_weight:.3f}).",
        ),
    ]

    feature_importance: List[Dict[str, Any]] = []
    feature_names = metadata["full_features"]

    for name, fname, clf, X_tr, y_tr, X_te, y_te, note in supervised_configs:
        t0 = time.perf_counter()
        clf.fit(X_tr, y_tr)
        elapsed = time.perf_counter() - t0
        y_pred = clf.predict(X_te)
        y_prob = clf.predict_proba(X_te)[:, 1] if hasattr(clf, "predict_proba") else None

        results.append(
            evaluate_binary_classifier(
                name=name,
                model_type="supervised_binary",
                y_true=y_te,
                y_pred=y_pred,
                y_score=y_prob,
                train_seconds=elapsed,
                notes=note,
            )
        )
        joblib.dump(clf, MODELS_DIR / fname)

        if name == "Random Forest" and hasattr(clf, "feature_importances_"):
            importances = clf.feature_importances_
            top_idx = np.argsort(importances)[::-1][:15]
            feature_importance = [
                {"feature": feature_names[i], "importance": round(float(importances[i]), 6)}
                for i in top_idx
            ]

    # KNN on stratified subset to keep runtime practical
    X_tr_knn, y_tr_knn = stratified_subsample(X_train_full, y_train_bin, max_samples=40_000)
    X_te_knn, y_te_knn = stratified_subsample(X_test_full, y_test_bin, max_samples=15_000)
    t0 = time.perf_counter()
    knn = KNeighborsClassifier(n_neighbors=5, n_jobs=-1)
    knn.fit(X_tr_knn, y_tr_knn)
    knn_elapsed = time.perf_counter() - t0
    knn_pred = knn.predict(X_te_knn)
    knn_prob = knn.predict_proba(X_te_knn)[:, 1]
    results.append(
        evaluate_binary_classifier(
            name="K-Nearest Neighbors (KNN)",
            model_type="supervised_binary",
            y_true=y_te_knn,
            y_pred=knn_pred,
            y_score=knn_prob,
            train_seconds=knn_elapsed,
            notes=f"Evaluated on stratified subset ({len(X_tr_knn):,} train / {len(X_te_knn):,} test).",
        )
    )
    joblib.dump(knn, MODELS_DIR / "knn.joblib")

    # Multiclass XGBoost for attack category identification
    t0 = time.perf_counter()
    xgb_multi = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.1,
        eval_metric="mlogloss",
        tree_method="hist",
        random_state=42,
        n_jobs=-1,
    )
    xgb_multi.fit(X_train_full, y_train_multi)
    multi_elapsed = time.perf_counter() - t0
    y_pred_multi = xgb_multi.predict(X_test_full)
    joblib.dump(xgb_multi, MODELS_DIR / "xgboost_multiclass.joblib")

    # Live-compatible 28-feature Multiclass XGBoost for TShark/manual flows
    t0 = time.perf_counter()
    xgb_live_multi = XGBClassifier(
        n_estimators=120,
        max_depth=7,
        learning_rate=0.1,
        eval_metric="mlogloss",
        tree_method="hist",
        random_state=42,
        n_jobs=-1,
    )
    xgb_live_multi.fit(X_train_live, y_train_multi)
    live_multi_elapsed = time.perf_counter() - t0
    y_pred_live_multi = xgb_live_multi.predict(X_test_live)
    joblib.dump(xgb_live_multi, MODELS_DIR / "xgboost_live_multiclass.joblib")

    multiclass_summary = {
        "model_name": "XGBoost Multiclass",
        "classes": [str(c) for c in label_encoder.classes_],
        "accuracy": round(float(accuracy_score(y_test_multi, y_pred_multi)), 6),
        "precision_weighted": round(
            float(precision_score(y_test_multi, y_pred_multi, average="weighted", zero_division=0)),
            6,
        ),
        "recall_weighted": round(
            float(recall_score(y_test_multi, y_pred_multi, average="weighted", zero_division=0)),
            6,
        ),
        "f1_weighted": round(
            float(f1_score(y_test_multi, y_pred_multi, average="weighted", zero_division=0)),
            6,
        ),
        "confusion_matrix": confusion_matrix(y_test_multi, y_pred_multi).tolist(),
        "train_seconds": round(multi_elapsed, 2),
        "live_28_feature_accuracy": round(float(accuracy_score(y_test_multi, y_pred_live_multi)), 6),
        "live_28_feature_f1_weighted": round(
            float(f1_score(y_test_multi, y_pred_live_multi, average="weighted", zero_division=0)),
            6,
        ),
        "live_train_seconds": round(live_multi_elapsed, 2),
    }

    # Select best binary supervised model prioritizing Recall, F1, and low FPR
    supervised_only = [r for r in results if r["model_type"] == "supervised_binary"]
    best_supervised = max(
        supervised_only,
        key=lambda r: (0.45 * r["recall"]) + (0.40 * r["f1_score"]) - (0.15 * r["false_positive_rate"]),
    )

    report = {
        "dataset": "CICIDS2017",
        "train_samples": int(len(X_train_full)),
        "test_samples": int(len(X_test_full)),
        "best_supervised_model": best_supervised["model_name"],
        "selection_criterion": "0.45*Recall + 0.40*F1 - 0.15*FPR (not accuracy alone)",
        "anomaly_detection_model": "Isolation Forest (Live 28-Feature)",
        "models": results,
        "multiclass_model": multiclass_summary,
        "top_features": feature_importance,
    }

    with open(EVAL_DIR / "metrics_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary, indent=2))
