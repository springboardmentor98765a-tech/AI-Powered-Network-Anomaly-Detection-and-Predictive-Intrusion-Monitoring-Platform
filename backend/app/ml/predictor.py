"""
ML inference and transparent risk scoring engine for intrusion prediction.
Loads the trained CICIDS2017 Random Forest + XGBoost bundle and exposes:
  - Flow-level threat & probability prediction
  - Transparent formula-based Risk Scoring (0-100 and 0-10)
  - High-risk security warning generation (>= 80/100)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.ml.preprocess_and_train import SELECTED_FEATURES

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
BUNDLE_PATH = ARTIFACTS_DIR / "intrusion_model_bundle.joblib"
REPORT_PATH = ARTIFACTS_DIR / "training_report.json"

VECTOR_SEVERITY_WEIGHTS = {
    "DDoS": 1.00,
    "Infiltration": 1.00,
    "Botnet": 0.95,
    "DoS": 0.92,
    "Web Attack": 0.88,
    "Brute Force": 0.82,
    "PortScan": 0.68,
    "Other Attack": 0.80,
    "BENIGN": 0.08,
}

HIGH_EXPOSURE_PORTS = {
    21: 88.0,
    22: 92.0,
    23: 95.0,
    53: 82.0,
    80: 90.0,
    443: 84.0,
    445: 94.0,
    1433: 92.0,
    3306: 92.0,
    3389: 95.0,
    5432: 92.0,
    6379: 94.0,
    8080: 85.0,
}

_CACHED_BUNDLE: dict[str, Any] | None = None


def get_model_bundle() -> dict[str, Any]:
    global _CACHED_BUNDLE
    if _CACHED_BUNDLE is None:
        if not BUNDLE_PATH.exists():
            raise FileNotFoundError(
                f"Trained intrusion model bundle not found at {BUNDLE_PATH}. "
                "Run `python -m app.ml.preprocess_and_train` first."
            )
        _CACHED_BUNDLE = joblib.load(BUNDLE_PATH)
    return _CACHED_BUNDLE


def get_training_report() -> dict[str, Any]:
    if REPORT_PATH.exists():
        with open(REPORT_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    bundle = get_model_bundle()
    return bundle["training_report"]


def classify_probability_level(prob_pct: float) -> str:
    if prob_pct >= 80.0:
        return "Very High"
    if prob_pct >= 60.0:
        return "High"
    if prob_pct >= 30.0:
        return "Medium"
    return "Low"


def classify_risk_level(score_100: float) -> str:
    if score_100 >= 85.0:
        return "CRITICAL"
    if score_100 >= 60.0:
        return "HIGH"
    if score_100 >= 30.0:
        return "MEDIUM"
    return "LOW"


def calculate_risk_score(
    attack_probability_pct: float,
    prediction_confidence_pct: float,
    predicted_category: str,
    behavioral_anomaly_idx: float,
    asset_exposure_idx: float,
) -> dict[str, Any]:
    """
    Transparent Risk Score Formula (0 - 100 and 0 - 10):
      Risk Score = 0.45 * P_attack
                 + 0.25 * (C_pred * W_severity)
                 + 0.20 * B_anomaly
                 + 0.10 * E_exposure
    """
    sev_weight = VECTOR_SEVERITY_WEIGHTS.get(predicted_category, 0.75)

    p_attack = float(np.clip(attack_probability_pct, 0.0, 100.0))
    pred_impact = float(np.clip(prediction_confidence_pct * sev_weight, 0.0, 100.0))
    b_anom = float(np.clip(behavioral_anomaly_idx, 0.0, 100.0))
    e_exp = float(np.clip(asset_exposure_idx, 0.0, 100.0))

    c_prob = round(0.45 * p_attack, 2)
    c_pred = round(0.25 * pred_impact, 2)
    c_behav = round(0.20 * b_anom, 2)
    c_exp = round(0.10 * e_exp, 2)

    raw_total = c_prob + c_pred + c_behav + c_exp
    risk_100 = round(float(np.clip(raw_total, 0.0, 100.0)), 1)
    risk_10 = round(risk_100 / 10.0, 1)
    risk_level = classify_risk_level(risk_100)

    warning_triggered = risk_100 >= 80.0
    recommendations = []
    if risk_100 >= 80.0:
        recommendations = [
            "Rotate privileged administrator, database, and SSH passwords immediately.",
            "Audit exposed data points, SQL/Redis/DB endpoints, and sensitive API routes.",
            "Inspect perimeter access points, VPN gateways, and firewall ACL ingress rules.",
            "Review elevated suspicious IP activity and enable automated rate limiting.",
        ]
    elif risk_100 >= 60.0:
        recommendations = [
            "Audit active sessions and tighten firewall port rules on targeted services.",
            "Increase monitoring frequency on affected subnets and verify MFA enforcement.",
        ]
    elif risk_100 >= 30.0:
        recommendations = [
            "Monitor recurring traffic deviations and validate whitelist baseline integrity.",
        ]
    else:
        recommendations = [
            "Maintain standard continuous traffic monitoring and baseline telemetry checks.",
        ]

    return {
        "risk_score_100": risk_100,
        "risk_score_10": risk_10,
        "risk_level": risk_level,
        "formula_expression": (
            "Risk = 0.45 × Attack_Probability + 0.25 × (Prediction_Confidence × Severity_Weight) "
            "+ 0.20 × Behavioral_Anomaly_Index + 0.10 × Asset_Exposure_Index"
        ),
        "formula_components": [
            {
                "factor": "Attack Probability (ML Model)",
                "raw_value": round(p_attack, 1),
                "weight": 0.45,
                "contribution": c_prob,
            },
            {
                "factor": f"Prediction Confidence × Severity ({predicted_category}, w={sev_weight:.2f})",
                "raw_value": round(pred_impact, 1),
                "weight": 0.25,
                "contribution": c_pred,
            },
            {
                "factor": "Behavioral Telemetry Anomaly Index",
                "raw_value": round(b_anom, 1),
                "weight": 0.20,
                "contribution": c_behav,
            },
            {
                "factor": "Target Asset & Port Exposure",
                "raw_value": round(e_exp, 1),
                "weight": 0.10,
                "contribution": c_exp,
            },
        ],
        "high_risk_warning": warning_triggered,
        "warning_message": (
            f"CRITICAL RISK WARNING ({risk_100}/100): Imminent intrusion risk detected. "
            "Check passwords, verify sensitive data points, and audit network access points immediately."
            if warning_triggered
            else None
        ),
        "recommended_checks": recommendations,
    }


def compute_flow_behavioral_index(flow: dict[str, float]) -> float:
    """Computes a 0-100 behavioral anomaly score from raw flow features."""
    score = 15.0
    pkt_rate = float(flow.get("Flow Packets/s", 0.0))
    byte_rate = float(flow.get("Flow Bytes/s", 0.0))
    syn_cnt = float(flow.get("SYN Flag Count", 0.0))
    rst_cnt = float(flow.get("RST Flag Count", 0.0))
    iat_mean = float(flow.get("Flow IAT Mean", 10000.0))
    fwd_pkts = float(flow.get("Total Fwd Packets", 0.0))

    if pkt_rate > 5000:
        score += 30.0
    elif pkt_rate > 500:
        score += 18.0

    if byte_rate > 1_000_000:
        score += 20.0
    elif byte_rate > 100_000:
        score += 10.0

    if syn_cnt >= 2 or rst_cnt >= 2:
        score += 15.0
    if 0 <= iat_mean < 500:
        score += 15.0
    if fwd_pkts > 20:
        score += 8.0

    return float(np.clip(score, 0.0, 100.0))


def predict_flow(features: dict[str, float], behavioral_override: float | None = None) -> dict[str, Any]:
    """
    Runs real-time supervised ML inference (XGBoost + Random Forest Ensemble)
    on a single network flow feature dictionary and returns threat prediction,
    attack probability analysis, and transparent risk scoring.
    """
    bundle = get_model_bundle()
    scaler = bundle["scaler"]
    rf_model = bundle["rf_model"]
    xgb_model = bundle["xgb_model"]
    label_encoder = bundle["label_encoder"]
    clip_low = bundle["clip_low"]
    clip_high = bundle["clip_high"]
    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("BENIGN")

    # Fill missing features with training medians (scaler.center_)
    row_values = []
    clean_flow = {}
    for idx, feat in enumerate(SELECTED_FEATURES):
        default_val = float(scaler.center_[idx]) if hasattr(scaler, "center_") else 0.0
        val = float(features.get(feat, default_val))
        if not np.isfinite(val):
            val = default_val
        clean_flow[feat] = val
        clipped = float(np.clip(val, clip_low[feat], clip_high[feat]))
        row_values.append(clipped)

    X_df = pd.DataFrame([row_values], columns=SELECTED_FEATURES)
    X_scaled = scaler.transform(X_df)

    rf_probs = rf_model.predict_proba(X_scaled)[0]
    xgb_probs = xgb_model.predict_proba(X_scaled)[0]
    ens_probs = 0.55 * xgb_probs + 0.45 * rf_probs

    pred_idx = int(np.argmax(ens_probs))
    predicted_category = class_names[pred_idx]
    confidence_pct = round(float(ens_probs[pred_idx]) * 100.0, 2)

    benign_prob = float(ens_probs[benign_idx])
    attack_probability_pct = round((1.0 - benign_prob) * 100.0, 2)
    probability_level = classify_probability_level(attack_probability_pct)

    # Secondary most likely attack if predicted BENIGN
    if predicted_category == "BENIGN":
        non_benign = [(c, float(ens_probs[i]) * 100.0) for i, c in enumerate(class_names) if i != benign_idx]
        non_benign.sort(key=lambda x: x[1], reverse=True)
        most_likely_threat = non_benign[0][0] if non_benign else "BENIGN"
    else:
        most_likely_threat = predicted_category

    class_probabilities = [
        {
            "category": cname,
            "ensemble_pct": round(float(ens_probs[i]) * 100.0, 2),
            "xgboost_pct": round(float(xgb_probs[i]) * 100.0, 2),
            "random_forest_pct": round(float(rf_probs[i]) * 100.0, 2),
        }
        for i, cname in enumerate(class_names)
    ]
    class_probabilities.sort(key=lambda x: x["ensemble_pct"], reverse=True)

    dst_port = int(clean_flow.get("Destination Port", 80))
    asset_exposure = HIGH_EXPOSURE_PORTS.get(dst_port, 62.0 if dst_port < 1024 else 45.0)
    behavioral_idx = (
        float(behavioral_override)
        if behavioral_override is not None
        else compute_flow_behavioral_index(clean_flow)
    )
    if predicted_category == "BENIGN" and attack_probability_pct < 20.0:
        behavioral_idx = min(behavioral_idx, 20.0)

    risk_result = calculate_risk_score(
        attack_probability_pct=attack_probability_pct,
        prediction_confidence_pct=confidence_pct,
        predicted_category=predicted_category,
        behavioral_anomaly_idx=behavioral_idx,
        asset_exposure_idx=asset_exposure,
    )

    is_threat = predicted_category != "BENIGN" or attack_probability_pct >= 50.0
    threat_notice = (
        f"PREDICTED THREAT NOTICE: {most_likely_threat} vector detected targeting port {dst_port} "
        f"with {attack_probability_pct:.1f}% intrusion probability ({probability_level})."
        if is_threat
        else f"BASELINE SAFE: Traffic conforms to normal baseline ({100.0 - attack_probability_pct:.1f}% benign confidence)."
    )

    return {
        "is_threat_predicted": is_threat,
        "predicted_category": predicted_category,
        "most_likely_threat": most_likely_threat,
        "threat_notice": threat_notice,
        "attack_probability_pct": attack_probability_pct,
        "probability_level": probability_level,
        "confidence_pct": confidence_pct,
        "destination_port": dst_port,
        "model_votes": {
            "ensemble_prediction": predicted_category,
            "xgboost_prediction": class_names[int(np.argmax(xgb_probs))],
            "random_forest_prediction": class_names[int(np.argmax(rf_probs))],
        },
        "class_probabilities": class_probabilities,
        "risk_scoring": risk_result,
    }
