
import json
import threading
from pathlib import Path
from typing import Any

import numpy as np
from catboost import CatBoostClassifier


BACKEND_DIR = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = BACKEND_DIR / "artifacts"

_model = None
_feature_columns = None
_imputer_medians = None
_label_classes = None
_model_metadata = None

_model_lock = threading.Lock()


def load_module7_model():
    """Load the multiclass model and preprocessing artifacts once."""
    global _model
    global _feature_columns
    global _imputer_medians
    global _label_classes
    global _model_metadata

    if _model is not None:
        return

    with _model_lock:
        if _model is not None:
            return

        required_files = [
            "netshield_catboost_multiclass.cbm",
            "feature_columns.json",
            "imputer_medians.json",
            "label_classes.json",
            "model_metadata.json",
        ]

        for filename in required_files:
            path = ARTIFACT_DIR / filename
            if not path.exists():
                raise FileNotFoundError(
                    f"Module 7 artifact not found: {filename}"
                )

        with open(ARTIFACT_DIR / "feature_columns.json") as f:
            features = json.load(f)

        with open(ARTIFACT_DIR / "imputer_medians.json") as f:
            medians = json.load(f)

        with open(ARTIFACT_DIR / "label_classes.json") as f:
            classes = json.load(f)

        with open(ARTIFACT_DIR / "model_metadata.json") as f:
            metadata = json.load(f)

        if isinstance(medians, dict):
            median_values = [medians[name] for name in features]
        else:
            median_values = medians

        if len(features) != 78:
            raise RuntimeError("Expected exactly 78 model features.")

        if len(median_values) != len(features):
            raise RuntimeError("Feature and median counts do not match.")

        if len(classes) != 15:
            raise RuntimeError("Expected exactly 15 classification labels.")

        if not np.isfinite(np.asarray(median_values, dtype=float)).all():
            raise RuntimeError("Invalid imputation median values.")

        model = CatBoostClassifier()
        model.load_model(
            str(ARTIFACT_DIR / "netshield_catboost_multiclass.cbm")
        )

        if model.classes_.shape[0] != len(classes):
            raise RuntimeError("Model and label class counts do not match.")

        _model = model
        _feature_columns = features
        _imputer_medians = np.asarray(median_values, dtype=float)
        _label_classes = classes
        _model_metadata = metadata


def predict_intrusion(features: dict[str, Any]) -> dict:
    """Predict one network flow using the Module 7 multiclass model."""
    load_module7_model()

    if not isinstance(features, dict):
        raise ValueError("Features must be provided as a dictionary.")

    missing = [name for name in _feature_columns if name not in features]

    if missing:
        raise ValueError(
            f"Missing required features: {', '.join(missing[:10])}"
        )

    values = []

    for index, name in enumerate(_feature_columns):
        value = features[name]

        if value is None:
            values.append(_imputer_medians[index])
            continue

        if isinstance(value, bool):
            raise ValueError(f"Invalid boolean value for {name}.")

        try:
            numeric_value = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"Feature '{name}' must be numeric.")

        if np.isnan(numeric_value):
            numeric_value = _imputer_medians[index]

        if not np.isfinite(numeric_value):
            raise ValueError(f"Feature '{name}' must be finite.")

        values.append(numeric_value)

    sample = np.asarray(values, dtype=float).reshape(1, -1)

    probabilities = _model.predict_proba(sample)[0]
    predicted_index = int(np.argmax(probabilities))

    top_indices = np.argsort(probabilities)[::-1][:3]

    top_predictions = [
        {
            "attack_type": _label_classes[int(index)],
            "confidence": round(float(probabilities[index]) * 100, 2),
        }
        for index in top_indices
    ]

    return {
        "predicted_attack": _label_classes[predicted_index],
        "confidence": round(
            float(probabilities[predicted_index]) * 100, 2
        ),
        "top_predictions": top_predictions,
        "model": "NetShield AI CatBoost Multiclass",
        "number_of_classes": len(_label_classes),
    }


def get_module7_model_info() -> dict:
    """Return model information for the dashboard."""
    load_module7_model()

    return {
        **_model_metadata,
        "status": "loaded",
        "classes": _label_classes,
        "features": len(_feature_columns),
    }
