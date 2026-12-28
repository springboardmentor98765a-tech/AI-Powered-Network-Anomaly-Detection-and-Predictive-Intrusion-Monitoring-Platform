"""
Multi-algorithm benchmark training pipeline for NetShield AI Detection.

Trains and evaluates five supervised classifiers on the preprocessed CICIDS2017
dataset using a shared stratified holdout split and 5-fold StratifiedKFold
cross-validation:
  - Decision Tree
  - Random Forest
  - K-Nearest Neighbors (KNN)
  - XGBoost
  - Logistic Regression

Selects the highest-performing algorithm by holdout accuracy (tie-broken by
macro F1), persists the selected model bundle (.joblib), and writes full
evaluation metrics to artifacts/ai_detection_report.json.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from app.ml.predictor import get_model_bundle
from app.ml.preprocess_and_train import SELECTED_FEATURES, load_and_preprocess_cicids2017

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
BEST_MODEL_PATH = ARTIFACTS_DIR / "ai_detection_model.joblib"
REPORT_PATH = ARTIFACTS_DIR / "ai_detection_report.json"

CV_SUBSET_SIZE = 15000


def _build_models(num_classes: int) -> list[tuple[str, str, str, object]]:
    """Return (key, display_name, chart_color, estimator) tuples."""
    return [
        (
            "xgboost",
            "XGBoost",
            "#2563eb",
            XGBClassifier(
                n_estimators=160,
                max_depth=6,
                learning_rate=0.12,
                subsample=0.9,
                colsample_bytree=0.9,
                eval_metric="mlogloss",
                random_state=42,
                n_jobs=-1,
            ),
        ),
        (
            "random_forest",
            "Random Forest",
            "#059669",
            RandomForestClassifier(
                n_estimators=150,
                max_depth=22,
                min_samples_split=2,
                random_state=42,
                n_jobs=-1,
            ),
        ),
        (
            "decision_tree",
            "Decision Tree",
            "#d97706",
            DecisionTreeClassifier(
                max_depth=18,
                min_samples_split=4,
                random_state=42,
            ),
        ),
        (
            "knn",
            "KNN",
            "#7c3aed",
            make_pipeline(
                StandardScaler(),
                KNeighborsClassifier(
                    n_neighbors=5,
                    weights="distance",
                    n_jobs=-1,
                ),
            ),
        ),
        (
            "logistic_regression",
            "Logistic Regression",
            "#dc2626",
            make_pipeline(
                StandardScaler(),
                LogisticRegression(
                    max_iter=500,
                    random_state=42,
                ),
            ),
        ),
    ]


def train_and_benchmark() -> dict:
    """Load full stratified CICIDS2017 dataset, benchmark 5 algorithms, and persist best model."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    print("[LOAD] Streaming full CICIDS2017 archive via shared preprocessor...")
    df, prep_summary = load_and_preprocess_cicids2017()
    feature_cols = list(SELECTED_FEATURES)

    # Reuse the production RobustScaler & clipping bounds for train/inference parity
    base_bundle = get_model_bundle()
    scaler = base_bundle["scaler"]
    clip_low = base_bundle["clip_low"]
    clip_high = base_bundle["clip_high"]
    label_encoder = base_bundle["label_encoder"]
    class_names = [str(c) for c in label_encoder.classes_]

    X_raw = df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0).copy()
    for feat in feature_cols:
        X_raw[feat] = np.clip(X_raw[feat].to_numpy(dtype=np.float64), clip_low[feat], clip_high[feat])

    X = np.clip(scaler.transform(X_raw), -1e5, 1e5).astype(np.float32)
    y = label_encoder.transform(df["AttackCategory"].astype(str))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    if len(X_train) > CV_SUBSET_SIZE:
        X_cv, _, y_cv, _ = train_test_split(
            X_train, y_train, train_size=CV_SUBSET_SIZE, random_state=42, stratify=y_train
        )
    else:
        X_cv, y_cv = X_train, y_train

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    models = _build_models(len(class_names))

    results: list[dict] = []
    fitted_models: dict[str, object] = {}
    confusion_matrices: dict[str, list[list[int]]] = {}

    benign_idx = class_names.index("BENIGN")
    benign_X = X[y == benign_idx]
    baseline_stats = {}
    for idx, col in enumerate(feature_cols):
        col_vals = benign_X[:, idx].astype(np.float64)
        std_val = float(np.std(col_vals))
        baseline_stats[col] = {
            "mean": round(float(np.mean(col_vals)), 4),
            "std": round(std_val if std_val > 1e-6 else 1.0, 4),
            "median": round(float(np.median(col_vals)), 4),
        }

    for key, name, color, estimator in models:
        print(f"[TRAIN] Fitting {name}...")
        t0 = time.perf_counter()
        estimator.fit(X_train, y_train)
        train_seconds = round(time.perf_counter() - t0, 2)

        t_inf = time.perf_counter()
        y_pred = estimator.predict(X_test)
        inference_ms = round(((time.perf_counter() - t_inf) * 1000.0) / max(len(X_test), 1) * 1000.0, 2)

        acc = round(float(accuracy_score(y_test, y_pred)) * 100.0, 2)
        prec_weighted = round(float(precision_score(y_test, y_pred, average="weighted", zero_division=0)) * 100.0, 2)
        rec_weighted = round(float(recall_score(y_test, y_pred, average="weighted", zero_division=0)) * 100.0, 2)
        f1_weighted = round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)) * 100.0, 2)
        f1_macro = round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)) * 100.0, 2)

        # Safe vs Risky binary detection metrics
        benign_idx = class_names.index("BENIGN")
        y_true_bin = (y_test != benign_idx).astype(int)
        y_pred_bin = (y_pred != benign_idx).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
        detection_rate = round(float(tp / max(tp + fn, 1)) * 100.0, 2)
        false_positive_rate = round(float(fp / max(fp + tn, 1)) * 100.0, 2)

        print(f"[CV] Running 5-fold Stratified CV for {name}...")
        cv_scores = cross_val_score(estimator, X_cv, y_cv, cv=skf, scoring="accuracy", n_jobs=-1)
        cv_fold_pcts = [round(float(s) * 100.0, 2) for s in cv_scores]
        cv_mean = round(float(np.mean(cv_scores)) * 100.0, 2)
        cv_std = round(float(np.std(cv_scores)) * 100.0, 2)

        results.append(
            {
                "key": key,
                "name": name,
                "color": color,
                "accuracy_pct": acc,
                "precision_pct": prec_weighted,
                "recall_pct": rec_weighted,
                "f1_weighted_pct": f1_weighted,
                "f1_macro_pct": f1_macro,
                "cv_mean_pct": cv_mean,
                "cv_std_pct": cv_std,
                "cv_folds_pct": cv_fold_pcts,
                "detection_rate_pct": detection_rate,
                "false_positive_rate_pct": false_positive_rate,
                "train_seconds": train_seconds,
                "inference_us_per_flow": inference_ms,
                "is_selected": False,
            }
        )
        fitted_models[key] = estimator
        confusion_matrices[key] = confusion_matrix(y_test, y_pred).tolist()
        print(
            f"[DONE] {name}: acc={acc}%, f1_macro={f1_macro}%, cv={cv_mean}% (±{cv_std}%), time={train_seconds}s"
        )

    # Select highest-performing algorithm by test accuracy, then macro F1, then CV mean
    results.sort(
        key=lambda r: (r["accuracy_pct"], r["f1_macro_pct"], r["cv_mean_pct"]),
        reverse=True,
    )
    winner = results[0]
    winner["is_selected"] = True
    winner_model = fitted_models[winner["key"]]

    # Build reusable chart series for multi-color algorithm comparison line graphs
    metric_line_series = [
        {"metric": "Accuracy", **{r["key"]: r["accuracy_pct"] for r in results}},
        {"metric": "Precision", **{r["key"]: r["precision_pct"] for r in results}},
        {"metric": "Recall", **{r["key"]: r["recall_pct"] for r in results}},
        {"metric": "Weighted F1", **{r["key"]: r["f1_weighted_pct"] for r in results}},
        {"metric": "Macro F1", **{r["key"]: r["f1_macro_pct"] for r in results}},
        {"metric": "5-Fold CV Mean", **{r["key"]: r["cv_mean_pct"] for r in results}},
    ]

    cv_fold_line_series = [
        {"fold": f"Fold {i + 1}", **{r["key"]: r["cv_folds_pct"][i] for r in results}}
        for i in range(5)
    ]

    # Save winning model bundle (.joblib)
    model_bundle = {
        "model_key": winner["key"],
        "model_name": winner["name"],
        "model": winner_model,
        "label_encoder": label_encoder,
        "feature_cols": feature_cols,
        "class_names": class_names,
        "metrics": winner,
        "saved_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(model_bundle, BEST_MODEL_PATH, compress=3)
    bundle_size_bytes = BEST_MODEL_PATH.stat().st_size

    # Feature importance if supported by selected model
    feature_importances = []
    if hasattr(winner_model, "feature_importances_"):
        imps = winner_model.feature_importances_
        pairs = sorted(zip(feature_cols, imps), key=lambda x: x[1], reverse=True)
        feature_importances = [
            {"feature": f, "importance_pct": round(float(val) * 100.0, 2)}
            for f, val in pairs[:12]
        ]

    # Class distribution summary
    class_counts = df["AttackCategory"].value_counts().to_dict()
    class_distribution = [
        {"category": str(k), "count": int(v)} for k, v in class_counts.items()
    ]

    report = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "datasets": [
            {
                "name": "CICIDS2017 (MachineLearningCSV)",
                "status": "PREPROCESSED_AND_TRAINED",
                "total_rows": int(len(df)),
                "raw_rows_scanned": int(prep_summary.get("raw_rows_scanned", 2830743)),
                "features": len(feature_cols),
                "classes": len(class_names),
                "source_file": "data/raw/cicids2017/MachineLearningCSV.zip",
            },
            {
                "name": "UNSW-NB15",
                "status": "NOT_LOADED_LOCALLY",
                "total_rows": 0,
                "raw_rows_scanned": 0,
                "features": 0,
                "classes": 0,
                "source_file": "data/raw/unsw-nb15/ (optional plug-in dataset)",
            },
        ],
        "split": {
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "cv_samples": int(len(X_cv)),
            "cv_folds": 5,
        },
        "selected_model": {
            "key": winner["key"],
            "name": winner["name"],
            "accuracy_pct": winner["accuracy_pct"],
            "f1_macro_pct": winner["f1_macro_pct"],
            "cv_mean_pct": winner["cv_mean_pct"],
            "artifact_filename": BEST_MODEL_PATH.name,
            "artifact_format": "joblib",
            "artifact_size_bytes": bundle_size_bytes,
            "selection_reason": (
                f"Selected {winner['name']} automatically as the highest-performing classifier "
                f"({winner['accuracy_pct']}% holdout accuracy, {winner['f1_macro_pct']}% macro F1, "
                f"{winner['cv_mean_pct']}% 5-fold CV mean)."
            ),
        },
        "class_names": class_names,
        "feature_cols": feature_cols,
        "class_distribution": class_distribution,
        "algorithms": results,
        "metric_line_series": metric_line_series,
        "cv_fold_line_series": cv_fold_line_series,
        "feature_importances": feature_importances,
        "selected_confusion_matrix": confusion_matrices[winner["key"]],
        "baseline_stats": baseline_stats,
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[SAVED] Best model -> {BEST_MODEL_PATH} ({bundle_size_bytes:,} bytes)")
    print(f"[SAVED] Benchmark report -> {REPORT_PATH}")
    return report


if __name__ == "__main__":
    train_and_benchmark()
