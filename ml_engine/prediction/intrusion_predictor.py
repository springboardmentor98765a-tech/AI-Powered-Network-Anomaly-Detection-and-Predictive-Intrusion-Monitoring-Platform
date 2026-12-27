"""Reusable Intrusion Prediction & Risk Scoring Pipeline for NetShield AI (Module 4).

Uses trained Scikit-learn / XGBoost binary & multiclass models saved via Joblib
to classify traffic (BENIGN vs ATTACK), identify attack categories, compute
transparent risk scores (0-100), and explain contributing traffic indicators.

Note: Provides AI-assisted security screening and risk assessment. Does not
claim a classification result is proof or guarantee of a future attack.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np

from ml_engine.prediction.anomaly_detector import AnomalyDetector

BASE_DIR = Path(__file__).resolve().parents[1]
MODELS_DIR = Path(os.getenv("ML_MODELS_DIR", str(BASE_DIR / "models")))

CATEGORY_CRITICALITY_WEIGHT = {
    "BENIGN": 0.0,
    "PortScan": 0.55,
    "FTP-Patator": 0.70,
    "SSH-Patator": 0.75,
    "Web Attack": 0.80,
    "DoS": 0.82,
    "Bot": 0.85,
    "DDoS": 0.90,
    "Infiltration": 0.92,
    "Heartbleed": 0.98,
}


class IntrusionPredictor:
    """Thread-safe supervised intrusion classification and risk scoring engine."""

    def __init__(self, models_dir: Path | None = None):
        self.models_dir = models_dir or MODELS_DIR
        self.metadata: Dict[str, Any] = {}
        self.scaler_full = None
        self.scaler_live = None
        self.label_encoder = None
        self.binary_model = None
        self.multi_full_model = None
        self.multi_live_model = None
        self.anomaly_helper = AnomalyDetector(self.models_dir)
        self.is_loaded = False
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        meta_path = self.models_dir / "feature_metadata.json"
        if meta_path.exists():
            with open(meta_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)

        scaler_full_p = self.models_dir / "scaler_full.joblib"
        scaler_live_p = self.models_dir / "scaler_live.joblib"
        le_p = self.models_dir / "label_encoder.joblib"
        xgb_bin_p = self.models_dir / "xgboost_binary.joblib"
        rf_bin_p = self.models_dir / "random_forest.joblib"
        xgb_multi_p = self.models_dir / "xgboost_multiclass.joblib"
        xgb_live_multi_p = self.models_dir / "xgboost_live_multiclass.joblib"

        if scaler_full_p.exists():
            self.scaler_full = joblib.load(scaler_full_p)
        if scaler_live_p.exists():
            self.scaler_live = joblib.load(scaler_live_p)
        if le_p.exists():
            self.label_encoder = joblib.load(le_p)
        if xgb_bin_p.exists():
            self.binary_model = joblib.load(xgb_bin_p)
        elif rf_bin_p.exists():
            self.binary_model = joblib.load(rf_bin_p)
        if xgb_multi_p.exists():
            self.multi_full_model = joblib.load(xgb_multi_p)
        if xgb_live_multi_p.exists():
            self.multi_live_model = joblib.load(xgb_live_multi_p)

        self.is_loaded = (
            self.label_encoder is not None
            and (
                (self.multi_full_model is not None and self.scaler_full is not None)
                or (self.multi_live_model is not None and self.scaler_live is not None)
            )
        )

    def reload(self) -> bool:
        self.anomaly_helper.reload()
        self._load_artifacts()
        return self.is_loaded

    def predict_flow(
        self,
        features: Dict[str, Any],
        use_full_features: bool = False,
    ) -> Dict[str, Any]:
        """Classify a network flow and produce transparent risk score + explanation."""
        now_iso = datetime.now(timezone.utc).isoformat()
        indicators, heuristic_boost = self.anomaly_helper._compute_behavioral_indicators(features)

        if not self.is_loaded:
            # Honest fallback before training artifacts exist
            risk_score = min(100.0, round(heuristic_boost * 1.9, 2))
            predicted_class = "ATTACK" if risk_score >= 55 else "BENIGN"
            attack_category = indicators[0]["indicator"] if predicted_class == "ATTACK" and indicators else "BENIGN"
            severity = self._risk_to_severity(risk_score)
            return {
                "predicted_class": predicted_class,
                "attack_category": attack_category,
                "threat_severity": severity,
                "risk_score": risk_score,
                "confidence_score": None,
                "indicators": indicators,
                "explanation": (
                    "ML classification models not loaded yet; risk assessment derived from behavioral indicators."
                ),
                "model_used": "behavioral_rules_only",
                "timestamp": now_iso,
            }

        full_cols = self.metadata.get("full_features", [])
        live_cols = self.metadata.get("live_features", [])
        can_use_full = (
            use_full_features
            and self.multi_full_model is not None
            and self.scaler_full is not None
            and all(c in features for c in full_cols)
        )

        if can_use_full:
            vec = np.array([[float(features.get(c, 0.0) or 0.0) for c in full_cols]], dtype=np.float32)
            vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
            scaled = self.scaler_full.transform(vec)
            probs = self.multi_full_model.predict_proba(scaled)[0]
            model_used = "XGBoost Multiclass (Full 78-Feature)"
            bin_attack_prob = (
                float(self.binary_model.predict_proba(scaled)[0][1])
                if self.binary_model is not None
                else None
            )
        else:
            vec = np.array([[float(features.get(c, 0.0) or 0.0) for c in live_cols]], dtype=np.float32)
            vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
            scaled = self.scaler_live.transform(vec)
            probs = self.multi_live_model.predict_proba(scaled)[0]
            model_used = "XGBoost Multiclass (Live 28-Feature)"
            bin_attack_prob = None

        top_idx = int(np.argmax(probs))
        attack_category = str(self.label_encoder.inverse_transform([top_idx])[0])
        confidence = round(float(probs[top_idx]), 4)

        benign_idx_arr = np.where(self.label_encoder.classes_ == "BENIGN")[0]
        benign_prob = float(probs[benign_idx_arr[0]]) if len(benign_idx_arr) > 0 else 0.0
        non_benign_prob = max(0.0, 1.0 - benign_prob)
        effective_attack_prob = (
            max(non_benign_prob, bin_attack_prob)
            if bin_attack_prob is not None
            else non_benign_prob
        )

        # Transparent risk score (distinct from calibrated model probability):
        # 55% model attack probability + 25% attack category criticality + 20% behavioral boost
        cat_weight = CATEGORY_CRITICALITY_WEIGHT.get(attack_category, 0.70)
        if attack_category == "BENIGN" and effective_attack_prob < 0.45 and heuristic_boost < 20.0:
            predicted_class = "BENIGN"
            risk_score = round(min(34.0, (effective_attack_prob * 40.0) + (heuristic_boost * 0.5)), 2)
        else:
            if attack_category == "BENIGN" and effective_attack_prob >= 0.45:
                # Binary detector flagged elevated attack likelihood
                predicted_class = "ATTACK"
                # Pick highest-probability non-BENIGN category
                non_benign_probs = probs.copy()
                if len(benign_idx_arr) > 0:
                    non_benign_probs[benign_idx_arr[0]] = -1.0
                alt_idx = int(np.argmax(non_benign_probs))
                attack_category = str(self.label_encoder.inverse_transform([alt_idx])[0])
                cat_weight = CATEGORY_CRITICALITY_WEIGHT.get(attack_category, 0.70)
            else:
                predicted_class = "ATTACK" if attack_category != "BENIGN" else "BENIGN"

            raw_risk = (
                (effective_attack_prob * 55.0)
                + (cat_weight * 25.0)
                + (min(heuristic_boost, 40.0) * 0.5)
            )
            risk_score = round(float(np.clip(raw_risk, 0.0, 100.0)), 2)

        severity = self._risk_to_severity(risk_score)
        explanation = self._build_explanation(
            predicted_class, attack_category, risk_score, confidence, indicators
        )

        return {
            "predicted_class": predicted_class,
            "attack_category": attack_category,
            "threat_severity": severity,
            "risk_score": risk_score,
            "confidence_score": confidence,
            "indicators": indicators,
            "explanation": explanation,
            "model_used": model_used,
            "timestamp": now_iso,
        }

    @staticmethod
    def _risk_to_severity(score: float) -> str:
        if score >= 80.0:
            return "CRITICAL"
        if score >= 60.0:
            return "HIGH"
        if score >= 35.0:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _build_explanation(
        predicted_class: str,
        attack_category: str,
        risk_score: float,
        confidence: float,
        indicators: List[Dict[str, Any]],
    ) -> str:
        if predicted_class == "BENIGN":
            return (
                f"AI screening classifies this flow as BENIGN (model confidence {confidence*100:.1f}%, "
                f"risk score {risk_score:.1f}/100)."
            )
        msg = (
            f"AI-assisted screening indicates potential {attack_category} activity "
            f"(model confidence {confidence*100:.1f}%, transparent risk score {risk_score:.1f}/100). "
            "This screening output is an indicator for analyst review, not proof of an imminent attack."
        )
        if indicators:
            msg += " Contributing indicators: " + "; ".join(i["detail"] for i in indicators[:2])
        return msg
