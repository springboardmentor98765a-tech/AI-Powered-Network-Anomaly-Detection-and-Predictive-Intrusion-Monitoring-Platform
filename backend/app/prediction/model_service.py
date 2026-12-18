from pathlib import Path

import joblib

from app.prediction.features import feature_names


MODEL_PATH = (
    Path(__file__).resolve().parents[2]
    / "models"
    / "intrusion_model.joblib"
)

_model_bundle = None


def load_model():
    """Load the trained model once and reuse it."""

    global _model_bundle

    if _model_bundle is not None:
        return _model_bundle

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained model not found: {MODEL_PATH}"
        )

    bundle = joblib.load(MODEL_PATH)

    required_keys = {
        "model",
        "model_name",
        "features",
        "threshold",
        "classes",
    }

    missing = required_keys - set(bundle.keys())

    if missing:
        raise ValueError(
            f"Model bundle is missing: {sorted(missing)}"
        )

    expected_features = feature_names()

    if bundle["features"] != expected_features:
        raise ValueError(
            "Model feature order does not match the live feature specification."
        )

    if not hasattr(bundle["model"], "predict_proba"):
        raise ValueError(
            "The trained model does not support probability predictions."
        )

    _model_bundle = bundle
    return _model_bundle


def predict_flow(feature_values: dict) -> dict:
    """Predict whether one flow is benign or an attack."""

    bundle = load_model()

    features = bundle["features"]

    missing = [
        name for name in features
        if name not in feature_values
    ]

    if missing:
        raise ValueError(
            f"Missing live features: {missing}"
        )

    import pandas as pd

    row = pd.DataFrame(
        [[feature_values[name] for name in features]],
        columns=features,
    )

    probability = float(
        bundle["model"].predict_proba(row)[0][1]
    )

    threshold = float(bundle["threshold"])
    is_attack = probability >= threshold

    return {
        "prediction": "Attack" if is_attack else "Benign",
        "attack_probability": round(probability, 4),
        "threshold": threshold,
        "model_name": bundle["model_name"],
    }