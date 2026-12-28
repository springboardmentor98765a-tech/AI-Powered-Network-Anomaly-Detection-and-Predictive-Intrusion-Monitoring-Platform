
"""Module 7: AI Detection training, evaluation and deployment service."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

from sklearn.ensemble import (
    RandomForestClassifier,
    HistGradientBoostingClassifier,
)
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


BACKEND = Path(__file__).resolve().parents[2]
DATASET = BACKEND / "data" / "cic.csv"
MODEL_DIR = BACKEND / "models"
MODEL_PATH = MODEL_DIR / "intrusion_model.joblib"
STATE_PATH = MODEL_DIR / "module7_training.json"
HISTORY_PATH = MODEL_DIR / "module7_training_history.json"

_LOCK = threading.Lock()
_STATE_LOCK = threading.RLock()

_DEFAULT_STATE = {
    "run_id": None,
    "status": "idle",
    "progress": 0,
    "stage": "Ready to train",
    "message": "No training run yet",
    "started_at": None,
    "completed_at": None,
    "updated_at": None,
    "selected_model": None,
    "comparison": [],
    "validation_metrics": None,
    "test_metrics": None,
    "dataset_report": None,
    "confusion_matrix": None,
    "classification_report": None,
    "feature_importance": [],
    "model_path": None,
    "model_available": MODEL_PATH.exists(),
    "error": None,
}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")

    with temporary.open("w", encoding="utf-8") as file:
        json.dump(value, file, indent=2, default=str)

    os.replace(temporary, path)


def _read_json(path: Path, fallback):
    if not path.exists():
        return fallback

    try:
        with path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return fallback


def _save(value):
    with _STATE_LOCK:
        value["updated_at"] = _now()
        _write_json(STATE_PATH, value)


def state():
    with _STATE_LOCK:
        result = _read_json(STATE_PATH, dict(_DEFAULT_STATE))
        return result


def _recover_interrupted_run():
    """A run from a previous backend process cannot still be running."""
    current = _read_json(STATE_PATH, dict(_DEFAULT_STATE))

    if current.get("status") == "running":
        current.update({
            "status": "failed",
            "stage": "Interrupted",
            "progress": current.get("progress", 0),
            "message": "The previous backend process stopped during training.",
            "error": "Training was interrupted by a backend restart. Start a new run.",
            "completed_at": _now(),
        })
        _save(current)


def _update(run, stage=None, progress=None, message=None):
    if stage is not None:
        run["stage"] = stage

    if progress is not None:
        run["progress"] = int(progress)

    if message is not None:
        run["message"] = message

    _save(run)


def _append_history(run):
    history = _read_json(HISTORY_PATH, [])

    history.insert(0, {
        "run_id": run.get("run_id"),
        "status": run.get("status"),
        "started_at": run.get("started_at"),
        "completed_at": run.get("completed_at"),
        "selected_model": run.get("selected_model"),
        "validation_metrics": run.get("validation_metrics"),
        "test_metrics": run.get("test_metrics"),
        "dataset_report": run.get("dataset_report"),
        "error": run.get("error"),
    })

    _write_json(HISTORY_PATH, history[:50])


def training_history():
    return _read_json(HISTORY_PATH, [])


def _positive_class_probability(model, X):
    probabilities = model.predict_proba(X)
    classes = list(model.classes_)

    if 1 not in classes:
        raise ValueError("The trained model does not contain the Attack class (1).")

    return probabilities[:, classes.index(1)]


def _metrics(model, X, y, threshold=0.5):
    y = np.asarray(y).astype(int)
    probabilities = _positive_class_probability(model, X)
    predictions = (probabilities >= threshold).astype(int)

    try:
        auc = float(roc_auc_score(y, probabilities))
    except ValueError:
        auc = None

    return {
        "accuracy": round(float(accuracy_score(y, predictions)), 4),
        "precision": round(float(
            precision_score(y, predictions, zero_division=0)
        ), 4),
        "recall": round(float(
            recall_score(y, predictions, zero_division=0)
        ), 4),
        "f1": round(float(
            f1_score(y, predictions, zero_division=0)
        ), 4),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "threshold": round(float(threshold), 2),
    }


def _best_threshold(model, X, y):
    y = np.asarray(y).astype(int)
    probabilities = _positive_class_probability(model, X)

    best_threshold = 0.5
    best_f1 = -1.0

    for threshold in np.arange(0.20, 0.81, 0.02):
        predictions = (probabilities >= threshold).astype(int)
        score = f1_score(y, predictions, zero_division=0)

        if score > best_f1:
            best_f1 = float(score)
            best_threshold = float(threshold)

    return round(best_threshold, 2)


def _train_random_forest(data, run):
    model = RandomForestClassifier(
        n_estimators=25,
        max_depth=24,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
        warm_start=True,
    )

    # Grow the forest in batches so the dashboard can show progress.
    for count in range(25, 151, 25):
        model.set_params(n_estimators=count)
        model.fit(data.X_train, data.y_train)

        progress = 25 + int((count / 150) * 25)
        _update(
            run,
            stage="Training Random Forest",
            progress=progress,
            message=f"Random Forest: trained {count}/150 trees",
        )

    return model


def _train_hist_gradient_boosting(data, run):
    model = HistGradientBoostingClassifier(
        max_iter=20,
        max_leaf_nodes=31,
        learning_rate=0.1,
        l2_regularization=1.0,
        random_state=42,
        warm_start=True,
    )

    weights = compute_sample_weight(
        class_weight="balanced",
        y=data.y_train,
    )

    # Increase boosting iterations in batches.
    for count in range(20, 121, 20):
        model.set_params(max_iter=count)
        model.fit(
            data.X_train,
            data.y_train,
            sample_weight=weights,
        )

        progress = 55 + int((count / 120) * 25)
        _update(
            run,
            stage="Training HistGradientBoosting",
            progress=progress,
            message=f"HistGradientBoosting: completed {count}/120 iterations",
        )

    return model


def _run_training(run):
    try:
        _update(
            run,
            stage="Checking dataset",
            progress=3,
            message="Checking the existing CIC dataset",
        )

        if not DATASET.exists():
            raise FileNotFoundError(
                f"Existing CIC dataset not found: {DATASET}"
            )

        if DATASET.stat().st_size == 0:
            raise ValueError("The CIC dataset file is empty.")

        _update(
            run,
            stage="Loading and preprocessing dataset",
            progress=8,
            message="Preparing the existing CIC dataset",
        )

        data = prepare(str(DATASET))

        if (
            len(data.X_train) == 0
            or len(data.X_val) == 0
            or len(data.X_test) == 0
        ):
            raise ValueError(
                "Dataset preparation returned an empty training, validation or test split."
            )

        if len(np.unique(data.y_train)) < 2:
            raise ValueError(
                "Training data must contain both Benign and Attack classes."
            )

        run["dataset_report"] = {
            "file": data.report.get("file"),
            "rows_used": data.report.get("rows_used"),
            "features_used": data.report.get("features_used"),
            "labels_used": data.report.get("labels_used"),
            "split": data.report.get("split"),
            "training_rows": len(data.X_train),
            "validation_rows": len(data.X_val),
            "test_rows": len(data.X_test),
        }

        _update(
            run,
            stage="Dataset preprocessing completed",
            progress=20,
            message="Dataset prepared successfully",
        )

        candidates = []

        # Candidate 1: Random Forest
        rf = _train_random_forest(data, run)
        rf_threshold = _best_threshold(rf, data.X_val, data.y_val)
        rf_metrics = _metrics(
            rf, data.X_val, data.y_val, rf_threshold
        )
        candidates.append({
            "name": "Random Forest",
            "model": rf,
            "metrics": rf_metrics,
        })

        _update(
            run,
            stage="Random Forest validation completed",
            progress=53,
            message="Random Forest validation metrics calculated",
        )

        # Candidate 2: HistGradientBoosting
        gb = _train_hist_gradient_boosting(data, run)
        gb_threshold = _best_threshold(gb, data.X_val, data.y_val)
        gb_metrics = _metrics(
            gb, data.X_val, data.y_val, gb_threshold
        )
        candidates.append({
            "name": "HistGradientBoosting",
            "model": gb,
            "metrics": gb_metrics,
        })

        run["comparison"] = [
            {
                "model": item["name"],
                **item["metrics"],
            }
            for item in candidates
        ]

        _update(
            run,
            stage="Comparing candidate models",
            progress=83,
            message="Comparing models using validation F1-score",
        )

        # Select exactly one winner using validation F1.
        best = max(
            candidates,
            key=lambda item: (
                item["metrics"]["f1"],
                item["metrics"]["roc_auc"] or 0,
                item["metrics"]["recall"],
            ),
        )

        selected_model = best["model"]
        selected_threshold = best["metrics"]["threshold"]

        run["selected_model"] = best["name"]
        run["validation_metrics"] = best["metrics"]

        _update(
            run,
            stage="Evaluating selected model",
            progress=87,
            message=f"Selected {best['name']}; evaluating untouched test data",
        )

        y_test = np.asarray(data.y_test).astype(int)
        test_probabilities = _positive_class_probability(
            selected_model, data.X_test
        )
        test_predictions = (
            test_probabilities >= selected_threshold
        ).astype(int)

        test_metrics = _metrics(
            selected_model,
            data.X_test,
            y_test,
            selected_threshold,
        )

        matrix = confusion_matrix(
            y_test,
            test_predictions,
            labels=[0, 1],
        )

        report = classification_report(
            y_test,
            test_predictions,
            labels=[0, 1],
            target_names=["Benign", "Attack"],
            output_dict=True,
            zero_division=0,
        )

        feature_importance = []

        if hasattr(selected_model, "feature_importances_"):
            feature_importance = [
                {
                    "feature": str(feature),
                    "importance": round(float(score), 6),
                }
                for feature, score in sorted(
                    zip(data.features, selected_model.feature_importances_),
                    key=lambda item: item[1],
                    reverse=True,
                )[:15]
            ]

        run["test_metrics"] = test_metrics
        run["confusion_matrix"] = matrix.tolist()
        run["classification_report"] = report
        run["feature_importance"] = feature_importance

        _update(
            run,
            stage="Deploying selected model",
            progress=94,
            message="Saving the selected model for Module 4 prediction",
        )

        # Preserve the keys expected by the existing prediction workflow.
        bundle = {
            "model": selected_model,
            "model_name": best["name"],
            "features": list(data.features),
            "threshold": selected_threshold,
            "classes": ["Benign", "Attack"],
            "module": "AI Detection Module 7",
            "selection_metric": "validation_f1",
            "validation_metrics": best["metrics"],
            "test_metrics": test_metrics,
        }

        MODEL_DIR.mkdir(parents=True, exist_ok=True)

        temporary_model = MODEL_PATH.with_name(
            MODEL_PATH.name + ".tmp"
        )

        joblib.dump(bundle, temporary_model)
        os.replace(temporary_model, MODEL_PATH)

        run.update({
            "status": "completed",
            "progress": 100,
            "stage": "Training completed",
            "message": "Best model successfully evaluated and deployed",
            "completed_at": _now(),
            "model_path": str(MODEL_PATH.relative_to(BACKEND)),
            "model_available": True,
            "error": None,
        })

        _save(run)
        _append_history(run)

    except Exception as exc:
        run.update({
            "status": "failed",
            "stage": "Training failed",
            "message": "The training process failed. Check the error details.",
            "error": f"{type(exc).__name__}: {exc}",
            "completed_at": _now(),
            "model_available": MODEL_PATH.exists(),
        })

        _save(run)
        _append_history(run)

    finally:
        _LOCK.release()


def start_training():
    """Start exactly one background training run."""
    if not _LOCK.acquire(blocking=False):
        raise RuntimeError("A model training run is already in progress.")

    try:
        current = state()

        if current.get("status") == "running":
            # A stale persisted status is safe to replace only when
            # this process does not hold the training lock.
            run = {
                **_DEFAULT_STATE,
                "run_id": str(uuid.uuid4()),
                "status": "running",
                "progress": 0,
                "stage": "Starting",
                "message": "Training request accepted",
                "started_at": _now(),
            }
        else:
            run = {
                **_DEFAULT_STATE,
                "run_id": str(uuid.uuid4()),
                "status": "running",
                "progress": 0,
                "stage": "Starting",
                "message": "Training request accepted",
                "started_at": _now(),
            }

        _save(run)

        worker = threading.Thread(
            target=_run_training,
            args=(run,),
            name="module7-model-training",
            daemon=True,
        )
        worker.start()

        return state()

    except Exception:
        _LOCK.release()
        raise


def model_info():
    result = state()
    result["model_available"] = MODEL_PATH.exists()
    result["training_history"] = training_history()

    if MODEL_PATH.exists():
        try:
            bundle = joblib.load(MODEL_PATH)
            result["active_model"] = bundle.get("model_name")
            result["features_count"] = len(bundle.get("features", []))
            result["deployed_threshold"] = bundle.get("threshold")
        except Exception as exc:
            result["active_model"] = None
            result["model_load_error"] = str(exc)
    else:
        result["active_model"] = None

    return result


# Mark a run interrupted if the previous backend process stopped.
_recover_interrupted_run()
