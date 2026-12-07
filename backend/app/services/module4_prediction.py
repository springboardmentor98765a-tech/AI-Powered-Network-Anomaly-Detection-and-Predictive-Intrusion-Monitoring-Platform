"""Module 4: ML-based attack prediction and historical intrusion forecasting."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from app.services.network_monitor import monitor


BACKEND_DIR = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = BACKEND_DIR / "artifacts" / "module4"
MODEL_PATH = ARTIFACT_DIR / "attack_probability_model.joblib"
METRICS_PATH = ARTIFACT_DIR / "model_metrics.json"

_model_bundle: dict[str, Any] | None = None
_model_lock = threading.Lock()


def load_model() -> dict[str, Any]:
    """Load the existing trained model once per backend process."""
    global _model_bundle

    if _model_bundle is not None:
        return _model_bundle

    with _model_lock:
        if _model_bundle is not None:
            return _model_bundle

        if not MODEL_PATH.is_file():
            raise FileNotFoundError(
                f"Module 4 model artifact not found: {MODEL_PATH}"
            )

        bundle = joblib.load(MODEL_PATH)

        required_keys = {"model", "scaler", "feature_columns"}
        if not required_keys.issubset(bundle):
            raise RuntimeError("The Module 4 model artifact is incomplete.")

        if len(bundle["feature_columns"]) != 78:
            raise RuntimeError(
                "Expected the trained model to contain 78 features."
            )

        _model_bundle = bundle

    return _model_bundle


def get_model_info() -> dict[str, Any]:
    bundle = load_model()

    metrics = {}
    if METRICS_PATH.is_file():
        with METRICS_PATH.open("r", encoding="utf-8") as file:
            metrics = json.load(file)

    return {
        "model_name": bundle.get("model_name", "Trained attack classifier"),
        "dataset": metrics.get("dataset", "CIC-IDS2017"),
        "feature_count": len(bundle["feature_columns"]),
        "threshold": float(bundle.get("threshold", 0.5)),
        "metrics": metrics,
        "status": "loaded",
    }


def predict_attack(features: dict[str, Any]) -> dict[str, Any]:
    """Predict BENIGN or ATTACK from one complete 78-feature flow."""
    bundle = load_model()
    feature_columns = bundle["feature_columns"]

    missing = [name for name in feature_columns if name not in features]
    if missing:
        raise ValueError(
            f"Missing {len(missing)} required features: "
            + ", ".join(missing[:12])
        )

    ordered_values = []

    for name in feature_columns:
        value = features[name]

        if isinstance(value, bool):
            raise ValueError(f"Feature '{name}' must be numeric.")

        try:
            numeric_value = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"Feature '{name}' must be numeric.") from None

        if not np.isfinite(numeric_value):
            raise ValueError(f"Feature '{name}' must be finite.")

        ordered_values.append(numeric_value)

    feature_array = np.asarray(
        [ordered_values],
        dtype=np.float64,
    )

    scaled_features = bundle["scaler"].transform(feature_array)
    probabilities = bundle["model"].predict_proba(scaled_features)[0]

    classes = list(bundle["model"].classes_)
    if 1 not in classes:
        raise RuntimeError("The trained model has no ATTACK class (1).")

    attack_probability = float(probabilities[classes.index(1)])
    threshold = float(bundle.get("threshold", 0.5))

    prediction = (
        "ATTACK"
        if attack_probability >= threshold
        else "BENIGN"
    )

    return {
        "prediction": prediction,
        "attack_probability": round(attack_probability * 100, 2),
        "benign_probability": round(
            (1 - attack_probability) * 100, 2
        ),
        "threshold": round(threshold * 100, 2),
        "model_name": bundle.get(
            "model_name", "Trained attack classifier"
        ),
        "feature_count": len(feature_columns),
        "interpretation": (
            "The model classified this flow as potentially malicious."
            if prediction == "ATTACK"
            else "The model classified this flow as benign."
        ),
        "probability_note": (
            "This is the model's estimated attack score, not a "
            "calibrated guarantee of attack likelihood."
        ),
    }


def build_intrusion_forecast(minutes: int = 60) -> dict[str, Any]:
    """
    Estimate recurrence from repeated traffic patterns in the current
    in-memory capture buffer. This does not predict an exact attack time.
    """
    packets = monitor._window_packets(minutes)

    if not packets:
        return {
            "window_minutes": minutes,
            "captured_packets": 0,
            "recurrence_score": 0.0,
            "recurrence_level": "Insufficient history",
            "repeated_patterns": [],
            "message": (
                "No captured packet history is available for this window. "
                "Start Network Monitoring and collect traffic first."
            ),
            "history_scope": "Current in-memory packet buffer only",
        }

    source_counts = Counter()
    signature_counts = Counter()

    for packet in packets:
        source_ip = packet.get("source_ip", "unknown")
        destination_ip = packet.get("destination_ip", "unknown")
        destination_port = packet.get("destination_port", "unknown")
        protocol = packet.get("protocol", "unknown")

        source_counts[source_ip] += 1

        signature = (
            source_ip,
            destination_ip,
            destination_port,
            protocol,
        )
        signature_counts[signature] += 1

    repeated_signatures = {
        signature: count
        for signature, count in signature_counts.items()
        if count >= 3
    }

    repeated_packet_count = sum(repeated_signatures.values())

    recurrence_score = min(
        100.0,
        (repeated_packet_count / len(packets)) * 100.0,
    )

    if recurrence_score >= 75:
        recurrence_level = "High"
    elif recurrence_score >= 40:
        recurrence_level = "Moderate"
    elif recurrence_score > 0:
        recurrence_level = "Low"
    else:
        recurrence_level = "No repeated pattern detected"

    patterns = [
        {
            "source_ip": signature[0],
            "destination_ip": signature[1],
            "destination_port": signature[2],
            "protocol": signature[3],
            "occurrences": count,
        }
        for signature, count in sorted(
            repeated_signatures.items(),
            key=lambda item: item[1],
            reverse=True,
        )[:10]
    ]

    recurring_sources = [
        {"source_ip": ip, "packet_count": count}
        for ip, count in source_counts.most_common(5)
        if count >= 3
    ]

    return {
        "window_minutes": minutes,
        "captured_packets": len(packets),
        "recurrence_score": round(recurrence_score, 2),
        "recurrence_level": recurrence_level,
        "repeated_pattern_count": len(repeated_signatures),
        "repeated_patterns": patterns,
        "frequent_sources": recurring_sources,
        "message": (
            "Repeated traffic patterns were observed. Continued monitoring "
            "and investigation are recommended."
            if repeated_signatures
            else "No repeated traffic signature was detected in this window."
        ),
        "history_scope": (
            "Current in-memory packet buffer; history resets when the "
            "backend restarts and is limited by the monitor buffer."
        ),
        "forecast_note": (
            "This estimates recurrence from observed patterns. It does not "
            "predict an exact future attack time."
        ),
    }