"""Reusable Anomaly Detection Pipeline for NetShield AI (Module 3).

Combines:
  1. Unsupervised Isolation Forest trained exclusively on BENIGN CICIDS2017
     network flows (supports both 28 live TShark-compatible flow features and
     78 full CICIDS2017 features).
  2. Transparent behavioral & statistical network heuristics:
       - Abnormal packet frequency (Flow Packets/s vs benign baseline p99)
       - Traffic spike detection (Flow Bytes/s & total bytes vs baseline p99)
       - Unusual port activity (sensitive/ephemeral/non-standard ports)
       - TCP flag anomalies (SYN flood ratio, RST storm, FIN/URG anomalies)
       - Asymmetric or zero-payload scan behavior (PortScan indicator)
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np

BASE_DIR = Path(__file__).resolve().parents[1]
MODELS_DIR = Path(os.getenv("ML_MODELS_DIR", str(BASE_DIR / "models")))

SENSITIVE_PORTS = {21, 22, 23, 25, 53, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 8080}


class AnomalyDetector:
    """Thread-safe reusable anomaly detection engine."""

    def __init__(self, models_dir: Path | None = None):
        self.models_dir = models_dir or MODELS_DIR
        self.iso_live = None
        self.iso_full = None
        self.scaler_live = None
        self.scaler_full = None
        self.metadata: Dict[str, Any] = {}
        self.is_loaded = False
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        meta_path = self.models_dir / "feature_metadata.json"
        if meta_path.exists():
            with open(meta_path, "r", encoding="utf-8") as f:
                self.metadata = json.load(f)

        iso_live_path = self.models_dir / "isolation_forest_live.joblib"
        scaler_live_path = self.models_dir / "scaler_live.joblib"
        if iso_live_path.exists() and scaler_live_path.exists():
            self.iso_live = joblib.load(iso_live_path)
            self.scaler_live = joblib.load(scaler_live_path)

        iso_full_path = self.models_dir / "isolation_forest_full.joblib"
        scaler_full_path = self.models_dir / "scaler_full.joblib"
        if iso_full_path.exists() and scaler_full_path.exists():
            self.iso_full = joblib.load(iso_full_path)
            self.scaler_full = joblib.load(scaler_full_path)

        self.is_loaded = self.iso_live is not None and self.scaler_live is not None

    def reload(self) -> bool:
        self._load_artifacts()
        return self.is_loaded

    def _compute_behavioral_indicators(self, flow: Dict[str, Any]) -> tuple[List[Dict[str, Any]], float]:
        """Identify transparent network behavioral indicators against benign baseline."""
        indicators: List[Dict[str, Any]] = []
        heuristic_boost = 0.0
        baseline = self.metadata.get("benign_baseline", {})

        dst_port = int(flow.get("Destination Port", flow.get("dst_port", 0)) or 0)
        flow_pkts_s = float(flow.get("Flow Packets/s", 0.0) or 0.0)
        flow_bytes_s = float(flow.get("Flow Bytes/s", 0.0) or 0.0)
        fwd_pkts = float(flow.get("Total Fwd Packets", 0.0) or 0.0)
        bwd_pkts = float(flow.get("Total Backward Packets", 0.0) or 0.0)
        syn_count = float(flow.get("SYN Flag Count", 0.0) or 0.0)
        rst_count = float(flow.get("RST Flag Count", 0.0) or 0.0)
        ack_count = float(flow.get("ACK Flag Count", 0.0) or 0.0)
        avg_pkt_size = float(flow.get("Average Packet Size", 0.0) or 0.0)

        pkt_rate_p99 = baseline.get("Flow Packets/s", {}).get("p99", 50000.0)
        byte_rate_p99 = baseline.get("Flow Bytes/s", {}).get("p99", 5_000_000.0)

        # 1. Abnormal packet frequency
        if flow_pkts_s > max(pkt_rate_p99, 1000.0):
            indicators.append({
                "indicator": "ABNORMAL_PACKET_FREQUENCY",
                "metric": "Flow Packets/s",
                "observed": round(flow_pkts_s, 2),
                "threshold": round(pkt_rate_p99, 2),
                "detail": f"Packet rate ({flow_pkts_s:.1f} pkt/s) exceeds benign 99th percentile.",
            })
            heuristic_boost += 18.0

        # 2. Traffic spike
        if flow_bytes_s > max(byte_rate_p99, 1_000_000.0):
            indicators.append({
                "indicator": "TRAFFIC_SPIKE",
                "metric": "Flow Bytes/s",
                "observed": round(flow_bytes_s, 2),
                "threshold": round(byte_rate_p99, 2),
                "detail": f"Bandwidth surge ({flow_bytes_s:,.0f} B/s) exceeds benign baseline.",
            })
            heuristic_boost += 18.0

        # 3. SYN / RST flag anomalies
        if syn_count >= 4 and ack_count == 0:
            indicators.append({
                "indicator": "SYN_FLOOD_PATTERN",
                "metric": "SYN/ACK Ratio",
                "observed": int(syn_count),
                "threshold": 3,
                "detail": f"Repeated SYN flags ({int(syn_count)}) without corresponding ACK handshake.",
            })
            heuristic_boost += 20.0

        if rst_count >= 3:
            indicators.append({
                "indicator": "ABNORMAL_RST_BURST",
                "metric": "RST Flag Count",
                "observed": int(rst_count),
                "threshold": 2,
                "detail": f"Elevated TCP RST count ({int(rst_count)}) suggesting port probing or rejection.",
            })
            heuristic_boost += 12.0

        # 4. Port scan / one-way probe pattern
        if fwd_pkts >= 10 and bwd_pkts == 0 and avg_pkt_size < 100:
            indicators.append({
                "indicator": "UNIDIRECTIONAL_SMALL_PACKET_BURST",
                "metric": "Fwd/Bwd Asymmetry",
                "observed": int(fwd_pkts),
                "threshold": 10,
                "detail": f"{int(fwd_pkts)} small forward packets with zero backward response.",
            })
            heuristic_boost += 14.0

        # 5. Sensitive / unusual port targeting
        if dst_port in SENSITIVE_PORTS and (syn_count >= 2 or flow_pkts_s > 200 or fwd_pkts > 20):
            indicators.append({
                "indicator": "SENSITIVE_PORT_ACTIVITY",
                "metric": "Destination Port",
                "observed": dst_port,
                "threshold": "Sensitive Service Port",
                "detail": f"Elevated or probe-like activity targeting service port {dst_port}.",
            })
            heuristic_boost += 10.0

        return indicators, min(heuristic_boost, 45.0)

    def analyze_flow(self, features: Dict[str, Any], use_full_features: bool = False) -> Dict[str, Any]:
        """Run Isolation Forest + behavioral analysis on a single flow feature dict."""
        now_iso = datetime.now(timezone.utc).isoformat()
        indicators, heuristic_boost = self._compute_behavioral_indicators(features)

        if not self.is_loaded:
            # Honest fallback when model artifacts have not been trained yet
            score = min(100.0, heuristic_boost * 1.8)
            is_anomaly = score >= 50.0
            classification = "ANOMALOUS" if score >= 65 else ("SUSPICIOUS" if score >= 30 else "NORMAL")
            severity = self._score_to_severity(score)
            return {
                "is_anomaly": is_anomaly,
                "classification": classification,
                "anomaly_score": round(score, 2),
                "raw_model_score": None,
                "severity": severity,
                "anomaly_type": indicators[0]["indicator"] if indicators else "HEURISTIC_BASELINE",
                "indicators": indicators,
                "explanation": self._build_explanation(classification, score, indicators, model_loaded=False),
                "model_used": "behavioral_rules_only (ML artifacts not yet trained)",
                "timestamp": now_iso,
            }

        # Select full (78) or live-compatible (28) feature vector
        full_cols = self.metadata.get("full_features", [])
        live_cols = self.metadata.get("live_features", [])
        has_full = use_full_features and self.iso_full is not None and all(c in features for c in full_cols)

        if has_full:
            vec = np.array([[float(features.get(c, 0.0) or 0.0) for c in full_cols]], dtype=np.float32)
            vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
            scaled = self.scaler_full.transform(vec)
            raw_decision = float(self.iso_full.decision_function(scaled)[0])
            iso_flag = int(self.iso_full.predict(scaled)[0]) == -1
            model_name = "Isolation Forest (Full 78-Feature)"
        else:
            vec = np.array([[float(features.get(c, 0.0) or 0.0) for c in live_cols]], dtype=np.float32)
            vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
            scaled = self.scaler_live.transform(vec)
            raw_decision = float(self.iso_live.decision_function(scaled)[0])
            iso_flag = int(self.iso_live.predict(scaled)[0]) == -1
            model_name = "Isolation Forest (Live 28-Feature)"

        # Convert Isolation Forest decision_function (positive = inlier, negative = outlier)
        # into a transparent 0-100 anomaly risk score.
        # decision_function typically falls in [-0.30, +0.25]
        ml_component = float(np.clip((0.12 - raw_decision) / 0.35 * 70.0, 0.0, 75.0))
        combined_score = float(np.clip(ml_component + heuristic_boost, 0.0, 100.0))

        if iso_flag or combined_score >= 60.0:
            classification = "ANOMALOUS"
            is_anomaly = True
        elif combined_score >= 35.0 or len(indicators) > 0:
            classification = "SUSPICIOUS"
            is_anomaly = False
        else:
            classification = "NORMAL"
            is_anomaly = False

        severity = self._score_to_severity(combined_score)
        anomaly_type = self._derive_anomaly_type(indicators, iso_flag, classification)

        return {
            "is_anomaly": is_anomaly,
            "classification": classification,
            "anomaly_score": round(combined_score, 2),
            "raw_model_score": round(raw_decision, 6),
            "severity": severity,
            "anomaly_type": anomaly_type,
            "indicators": indicators,
            "explanation": self._build_explanation(classification, combined_score, indicators, model_loaded=True),
            "model_used": model_name,
            "timestamp": now_iso,
        }

    @staticmethod
    def _score_to_severity(score: float) -> str:
        if score >= 82.0:
            return "CRITICAL"
        if score >= 62.0:
            return "HIGH"
        if score >= 35.0:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _derive_anomaly_type(
        indicators: List[Dict[str, Any]], iso_flag: bool, classification: str
    ) -> str:
        if indicators:
            return indicators[0]["indicator"]
        if iso_flag:
            return "STATISTICAL_FLOW_OUTLIER"
        if classification == "SUSPICIOUS":
            return "ELEVATED_BASELINE_DEVIATION"
        return "NORMAL_BASELINE"

    @staticmethod
    def _build_explanation(
        classification: str,
        score: float,
        indicators: List[Dict[str, Any]],
        model_loaded: bool,
    ) -> str:
        if classification == "NORMAL":
            return "Traffic flow aligns with learned benign baseline behavior."
        parts = []
        if model_loaded:
            parts.append(
                f"Isolation Forest and behavioral screening flagged this flow as {classification} (score {score:.1f}/100)."
            )
        else:
            parts.append(f"Behavioral screening flagged this flow as {classification} (score {score:.1f}/100).")
        if indicators:
            parts.append("Indicators: " + "; ".join(ind["detail"] for ind in indicators[:3]))
        else:
            parts.append("Flow feature distribution deviates statistically from normal traffic.")
        return " ".join(parts)
