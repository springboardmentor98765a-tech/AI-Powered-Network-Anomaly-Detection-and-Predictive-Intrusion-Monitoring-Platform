# ==========================================
# NETSHIELD AI - HYBRID PREDICTION ENGINE
# ==========================================

import math

import pandas as pd

from .features import FEATURE_COLUMNS

from .model_loader import (
    load_classifier,
    load_anomaly_detector
)

from .detection_config import (
    ANOMALY_THRESHOLD,
    HIGH_CONFIDENCE_THRESHOLD,
    MEDIUM_CONFIDENCE_THRESHOLD,
    NORMAL_LABEL,
    KNOWN_ATTACK_LABELS,
    ENGINE_NAME,
    ENGINE_VERSION,
    ENGINE_MODE
)


# ==========================================
# VALIDATE INPUT FEATURES
# ==========================================

def prepare_prediction_input(features: dict):

    missing_features = [
        column
        for column in FEATURE_COLUMNS
        if column not in features
    ]

    if missing_features:

        raise ValueError(
            f"Missing features: {missing_features}"
        )

    unexpected_features = [
        column
        for column in features
        if column not in FEATURE_COLUMNS
    ]

    if unexpected_features:

        raise ValueError(
            f"Unexpected features: {unexpected_features}"
        )

    validated_features = {}

    for column in FEATURE_COLUMNS:

        try:

            value = float(features[column])

        except (TypeError, ValueError):

            raise ValueError(
                f"Invalid numeric value for {column}"
            )

        if not math.isfinite(value):

            raise ValueError(
                f"Non-finite value for {column}"
            )

        validated_features[column] = value

    return pd.DataFrame(
        [validated_features],
        columns=FEATURE_COLUMNS
    )


# ==========================================
# CONFIDENCE LEVEL
# ==========================================

def get_confidence_level(confidence):

    if confidence >= HIGH_CONFIDENCE_THRESHOLD:

        return "HIGH"

    if confidence >= MEDIUM_CONFIDENCE_THRESHOLD:

        return "MEDIUM"

    return "LOW"


# ==========================================
# COMBINED RISK ASSESSMENT
# ==========================================

def assess_risk(
    predicted_class,
    confidence,
    is_anomaly
):

    if predicted_class in KNOWN_ATTACK_LABELS:

        return {
            "classification": "KNOWN_ATTACK",
            "risk_level": "HIGH",
            "requires_review": True,
            "description": (
                f"Potential {predicted_class} "
                "activity detected by Random Forest."
            )
        }

    if predicted_class != NORMAL_LABEL:

        return {
            "classification": "UNRECOGNIZED_CLASS",
            "risk_level": "MEDIUM",
            "requires_review": True,
            "description": (
                "Unexpected model classification "
                "requires investigation."
            )
        }

    if is_anomaly:

        return {
            "classification": "SUSPICIOUS",
            "risk_level": "MEDIUM",
            "requires_review": True,
            "description": (
                "Traffic classified as benign but "
                "flagged by anomaly detection."
            )
        }

    if confidence < MEDIUM_CONFIDENCE_THRESHOLD:

        return {
            "classification": "UNCERTAIN",
            "risk_level": "MEDIUM",
            "requires_review": True,
            "description": (
                "Classification confidence is low. "
                "Manual review is recommended."
            )
        }

    return {
        "classification": "NORMAL",
        "risk_level": "LOW",
        "requires_review": False,
        "description": (
            "No known attack or anomaly "
            "was identified by the models."
        )
    }


# ==========================================
# HYBRID PREDICTION
# ==========================================

def predict_network_flow(features: dict):

    input_data = prepare_prediction_input(
        features
    )

    classifier = load_classifier()

    anomaly_detector = load_anomaly_detector()


    # Random Forest classification

    predicted_class = str(
        classifier.predict(input_data)[0]
    )

    probabilities = classifier.predict_proba(
        input_data
    )[0]

    class_probabilities = {
        str(label): round(float(probability), 6)

        for label, probability in zip(
            classifier.classes_,
            probabilities
        )
    }

    confidence = float(
        probabilities.max()
    )


    # Isolation Forest anomaly detection

    anomaly_score = float(
        anomaly_detector.score_samples(
            input_data
        )[0]
    )

    is_anomaly = bool(
        anomaly_score <= ANOMALY_THRESHOLD
    )


    # Combined risk assessment

    assessment = assess_risk(
        predicted_class=predicted_class,
        confidence=confidence,
        is_anomaly=is_anomaly
    )


    # Final prediction response

    return {

        "engine": ENGINE_NAME,

        "engine_version": ENGINE_VERSION,

        "mode": ENGINE_MODE,

        "random_forest": {

            "predicted_class": predicted_class,

            "confidence": round(confidence, 6),

            "confidence_level":
                get_confidence_level(confidence),

            "class_probabilities":
                class_probabilities
        },

        "isolation_forest": {

            "anomaly_score":
                round(anomaly_score, 6),

            "threshold": ANOMALY_THRESHOLD,

            "is_anomaly": is_anomaly
        },

        "assessment": assessment
    }


def predict_network_flows(input_data):
    """Batch inference using the existing trained models."""

    input_data = input_data.loc[:, FEATURE_COLUMNS].astype(float)

    if input_data.empty:
        return []

    classifier = load_classifier()
    anomaly_detector = load_anomaly_detector()

    probabilities = classifier.predict_proba(input_data)
    predictions = classifier.classes_[probabilities.argmax(axis=1)]
    scores = anomaly_detector.score_samples(input_data)

    results = []

    for predicted, probs, score in zip(
        predictions, probabilities, scores
    ):
        predicted_class = str(predicted)
        confidence = float(probs.max())
        anomaly_score = float(score)
        is_anomaly = bool(anomaly_score <= ANOMALY_THRESHOLD)

        results.append({
            "engine": ENGINE_NAME,
            "engine_version": ENGINE_VERSION,
            "mode": ENGINE_MODE,
            "random_forest": {
                "predicted_class": predicted_class,
                "confidence": round(confidence, 6),
                "confidence_level": get_confidence_level(confidence),
                "class_probabilities": {
                    str(label): round(float(probability), 6)
                    for label, probability in zip(
                        classifier.classes_, probs
                    )
                }
            },
            "isolation_forest": {
                "anomaly_score": round(anomaly_score, 6),
                "threshold": ANOMALY_THRESHOLD,
                "is_anomaly": is_anomaly
            },
            "assessment": assess_risk(
                predicted_class,
                confidence,
                is_anomaly
            )
        })

    return results
