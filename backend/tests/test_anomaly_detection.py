"""Focused regression tests for the Module 3 anomaly-detection pipeline."""
import json

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from app.ml import train as trainer
from app.ml.features import FEATURES, transform
from app.ml.predictor import Predictor


def training_frame() -> pd.DataFrame:
    """Small deterministic, labelled flow dataset with distinct benign/attack traffic."""
    rng = np.random.default_rng(7)
    rows = []
    for label, offset in (("BENIGN", 0.0), ("DDoS", 35.0)):
        for _ in range(48):
            values = np.maximum(rng.normal(4.0 + offset, 0.3, len(FEATURES)), 0.01)
            rows.append({**dict(zip(FEATURES, values)), "label": label})
    return pd.DataFrame(rows)


def test_cleaning_coerces_invalid_values_without_crashing():
    frame = training_frame().iloc[:3].copy()
    frame["duration"] = frame["duration"].astype(object)
    frame["fwd_bytes"] = frame["fwd_bytes"].astype(object)
    frame.loc[0, "duration"] = " 2.5 "
    frame.loc[1, "fwd_bytes"] = "not-a-number"
    cleaned = trainer.clean_dataframe(frame)

    assert len(cleaned) == 2
    assert cleaned["duration"].dtype.kind in "fi"


def test_isolation_forest_threshold_flags_extreme_anomaly_and_limits_normal_false_positives():
    rng = np.random.default_rng(11)
    benign_train = rng.normal(0, 0.25, (240, len(FEATURES)))
    benign_unseen = rng.normal(0, 0.25, (160, len(FEATURES)))
    anomalous = np.full((1, len(FEATURES)), 9.0)

    model, threshold = trainer.fit_anomaly_detector(benign_train)
    normal_scores = -model.score_samples(benign_unseen)
    attack_score = float(-model.score_samples(anomalous)[0])

    assert model.n_estimators == 200
    assert model.random_state == 42
    assert threshold == pytest.approx(np.percentile(-model.score_samples(benign_train), 97.5))
    assert float(np.mean(normal_scores > threshold)) <= 0.10
    assert attack_score > threshold


def test_training_uses_only_benign_training_split_and_saves_artifacts(tmp_path, monkeypatch):
    frame = training_frame()
    bundle_path = tmp_path / "netshield_models.joblib"
    metrics_path = tmp_path / "metrics.json"
    report_path = tmp_path / "detection_report.md"
    captured = {}
    original_fit = trainer.fit_anomaly_detector

    def capture_fit(benign_train):
        captured["rows"] = benign_train.copy()
        return original_fit(benign_train)

    monkeypatch.setattr(trainer, "load_data", lambda *_: (frame.copy(), "test fixture"))
    monkeypatch.setattr(trainer, "fit_anomaly_detector", capture_fit)
    monkeypatch.setattr(trainer, "HAS_XGB", False)
    monkeypatch.setattr(trainer, "BUNDLE_PATH", bundle_path)
    monkeypatch.setattr(trainer, "METRICS_PATH", metrics_path)
    monkeypatch.setattr(trainer, "REPORT_PATH", report_path)

    metrics = trainer.train(rows=len(frame))

    encoder = LabelEncoder().fit(frame["label"])
    labels = encoder.transform(frame["label"])
    raw_train, _, y_train, _ = train_test_split(
        transform(frame), labels, test_size=0.25, random_state=42, stratify=labels
    )
    expected_benign = StandardScaler().fit(raw_train).transform(raw_train)[
        y_train == encoder.transform(["BENIGN"])[0]
    ]
    bundle = joblib.load(bundle_path)

    assert np.allclose(captured["rows"], expected_benign)
    assert metrics["train_rows"] == 72
    assert metrics["test_rows"] == 24
    assert metrics["anomaly_detector"]["benign_train_rows"] == len(expected_benign)
    assert metrics["anomaly_detector"]["threshold"] == pytest.approx(bundle["anomaly_threshold"])
    assert metrics_path.exists() and report_path.exists()
    assert json.loads(metrics_path.read_text())["anomaly_detector"]["threshold"] == pytest.approx(
        bundle["anomaly_threshold"]
    )


def test_predictor_returns_bounded_score_and_threshold_decision():
    class IdentityScaler:
        def transform(self, values):
            return values

    class ScoreByFirstFeature:
        def score_samples(self, values):
            return -values[:, 0]

    class BenignClassifier:
        def predict_proba(self, values):
            return np.tile([0.9, 0.1], (len(values), 1))

    class Encoder:
        classes_ = np.array(["BENIGN", "DDoS"])

    predictor = Predictor()
    predictor._bundle = {
        "scaler": IdentityScaler(), "anomaly_model": ScoreByFirstFeature(),
        "anomaly_threshold": 0.5, "classifier": BenignClassifier(), "encoder": Encoder(),
    }

    normal = predictor.predict({"duration": 0, "protocol": "TCP"})
    anomalous = predictor.predict({"duration": 4, "protocol": "TCP"})

    assert normal["is_anomaly"] is False
    assert anomalous["is_anomaly"] is True
    assert 0.0 <= normal["anomaly_score"] <= 1.0
    assert 0.0 <= anomalous["anomaly_score"] <= 1.0
    assert anomalous["anomaly_score"] > normal["anomaly_score"]
