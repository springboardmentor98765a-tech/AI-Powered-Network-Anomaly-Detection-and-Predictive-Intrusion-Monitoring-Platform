# ==========================================
# NETSHIELD AI - ML API SERVICES
# ==========================================

from .features import FEATURE_COLUMNS

from .model_loader import (
    get_model_status,
    load_classifier,
    load_anomaly_detector,
    load_classifier_metrics,
    load_anomaly_metrics
)

from .prediction_engine import (
    predict_network_flow
)

from .detection_config import (
    ENGINE_NAME,
    ENGINE_VERSION,
    ENGINE_MODE,
    ANOMALY_THRESHOLD
)


# ==========================================
# ML ENGINE STATUS
# ==========================================

def get_ml_status():

    availability = get_model_status()

    classifier_ready = False

    anomaly_detector_ready = False

    errors = []

    try:

        load_classifier()

        classifier_ready = True

    except Exception:

        errors.append(
            "Random Forest model could not be loaded."
        )

    try:

        load_anomaly_detector()

        anomaly_detector_ready = True

    except Exception:

        errors.append(
            "Isolation Forest model could not be loaded."
        )

    return {

        "engine": ENGINE_NAME,

        "engine_version": ENGINE_VERSION,

        "mode": ENGINE_MODE,

        "engine_ready": (
            classifier_ready
            and anomaly_detector_ready
        ),

        "classifier_ready": classifier_ready,

        "anomaly_detector_ready":
            anomaly_detector_ready,

        "feature_count": len(FEATURE_COLUMNS),

        "anomaly_threshold": ANOMALY_THRESHOLD,

        "artifacts": availability,

        "errors": errors
    }


# ==========================================
# ML EVALUATION METRICS
# ==========================================

def get_ml_metrics():

    return {

        "engine": ENGINE_NAME,

        "mode": ENGINE_MODE,

        "classifier": {

            "model": "Random Forest",

            "metrics": load_classifier_metrics()
        },

        "anomaly_detector": {

            "model": "Isolation Forest",

            "metrics": load_anomaly_metrics(),

            "metrics_scope":
                "Original model evaluation",

            "active_threshold":
                ANOMALY_THRESHOLD
        }
    }


# ==========================================
# REQUIRED INPUT FEATURES
# ==========================================

def get_ml_features():

    return {

        "feature_count": len(FEATURE_COLUMNS),

        "features": FEATURE_COLUMNS,

        "input_type": "numeric",

        "all_features_required": True
    }


# ==========================================
# EXECUTE ML PREDICTION
# ==========================================

def execute_ml_prediction(features: dict):

    return predict_network_flow(features)