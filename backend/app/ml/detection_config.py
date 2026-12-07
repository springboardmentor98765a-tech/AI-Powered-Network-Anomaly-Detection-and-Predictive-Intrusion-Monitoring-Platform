# ==========================================
# NETSHIELD AI - DETECTION CONFIGURATION
# ==========================================

from pathlib import Path


# ==========================================
# MODEL ARTIFACT PATHS
# ==========================================

BACKEND_DIR = Path(__file__).resolve().parents[2]

ARTIFACTS_DIR = BACKEND_DIR / "ml_artifacts"

CLASSIFIER_MODEL_PATH = (
    ARTIFACTS_DIR / "random_forest.joblib"
)

ANOMALY_MODEL_PATH = (
    ARTIFACTS_DIR / "isolation_forest.joblib"
)

CLASSIFIER_METRICS_PATH = (
    ARTIFACTS_DIR / "classifier_metrics.json"
)

ANOMALY_METRICS_PATH = (
    ARTIFACTS_DIR / "anomaly_metrics.json"
)


# ==========================================
# DETECTION THRESHOLDS
# ==========================================

ANOMALY_THRESHOLD = -0.492763

HIGH_CONFIDENCE_THRESHOLD = 0.90

MEDIUM_CONFIDENCE_THRESHOLD = 0.70


# ==========================================
# TRAFFIC CLASSIFICATION
# ==========================================

NORMAL_LABEL = "Benign"

KNOWN_ATTACK_LABELS = {
    "FTP-BruteForce",
    "SSH-Bruteforce"
}


# ==========================================
# ENGINE CONFIGURATION
# ==========================================

ENGINE_NAME = "NetShield Hybrid Detection Engine"

ENGINE_VERSION = "1.0.0"

ENGINE_MODE = "EXPERIMENTAL"