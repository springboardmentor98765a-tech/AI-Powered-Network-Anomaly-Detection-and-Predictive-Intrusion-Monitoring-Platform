# ==========================================
# NETSHIELD AI - MODEL LOADER
# ==========================================

import json
import joblib

from functools import lru_cache

from sklearn.ensemble import (
    RandomForestClassifier,
    IsolationForest
)

from .features import FEATURE_COLUMNS

from .detection_config import (
    CLASSIFIER_MODEL_PATH,
    ANOMALY_MODEL_PATH,
    CLASSIFIER_METRICS_PATH,
    ANOMALY_METRICS_PATH
)


# ==========================================
# MODEL FEATURE VALIDATION
# ==========================================

def validate_model_features(model):

    expected_count = len(FEATURE_COLUMNS)

    actual_count = getattr(
        model,
        "n_features_in_",
        None
    )

    if actual_count != expected_count:

        raise ValueError(
            f"Model feature mismatch. "
            f"Expected {expected_count}, "
            f"received {actual_count}."
        )

    feature_names = getattr(
        model,
        "feature_names_in_",
        None
    )

    if feature_names is not None:

        if list(feature_names) != FEATURE_COLUMNS:

            raise ValueError(
                "Model feature order does not match "
                "the configured feature order."
            )


# ==========================================
# LOAD RANDOM FOREST
# ==========================================

@lru_cache(maxsize=1)
def load_classifier():

    if not CLASSIFIER_MODEL_PATH.exists():

        raise FileNotFoundError(
            "Random Forest model was not found."
        )

    model = joblib.load(
        CLASSIFIER_MODEL_PATH
    )

    if not isinstance(
        model,
        RandomForestClassifier
    ):

        raise TypeError(
            "Invalid classifier model."
        )

    validate_model_features(model)

    return model


# ==========================================
# LOAD ISOLATION FOREST
# ==========================================

@lru_cache(maxsize=1)
def load_anomaly_detector():

    if not ANOMALY_MODEL_PATH.exists():

        raise FileNotFoundError(
            "Isolation Forest model was not found."
        )

    model = joblib.load(
        ANOMALY_MODEL_PATH
    )

    if not isinstance(
        model,
        IsolationForest
    ):

        raise TypeError(
            "Invalid anomaly detection model."
        )

    validate_model_features(model)

    return model


# ==========================================
# LOAD EVALUATION METRICS
# ==========================================

def load_classifier_metrics():

    with open(
        CLASSIFIER_METRICS_PATH,
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


def load_anomaly_metrics():

    with open(
        ANOMALY_METRICS_PATH,
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


# ==========================================
# MODEL AVAILABILITY
# ==========================================

def get_model_status():

    return {
        "classifier_available":
            CLASSIFIER_MODEL_PATH.exists(),

        "anomaly_detector_available":
            ANOMALY_MODEL_PATH.exists(),

        "classifier_metrics_available":
            CLASSIFIER_METRICS_PATH.exists(),

        "anomaly_metrics_available":
            ANOMALY_METRICS_PATH.exists()
    }