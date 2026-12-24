# NetShield AI — Module 7 (AI detection) and Weeks 7-8 (validation, performance) tests
import io

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.ml import train as trainer
from app.ml.behavior import analyze_hosts
from app.ml.features import FEATURES, balanced_sample, load_cicids, load_unsw
from app.ml.predictor import predictor
from app.ml.synthetic import generate_flow
from app.routers import detection


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client, username="admin", password="admin-test-pass"):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def cicids_csv(path, labels):
    """A small file with the real CICIDS2017 headers (note the leading spaces)."""
    n = len(labels)
    pd.DataFrame({
        " Destination Port": np.where(np.arange(n) % 5 == 0, 53, 80), " Flow Duration": np.arange(n) * 1000 + 1_000_000,
        " Total Fwd Packets": np.arange(n) + 1, " Total Backward Packets": 2, "Total Length of Fwd Packets": 100,
        " Total Length of Bwd Packets": 200, "Flow Bytes/s": 300.0, " Flow Packets/s": 3.0, "FIN Flag Count": 0,
        " SYN Flag Count": 1, " RST Flag Count": 0, " ACK Flag Count": 1, " Average Packet Size": 100.0,
        " Label": labels,
    }).to_csv(path, index=False, encoding="latin-1")


# ------------------------------------------------------------------ dataset loading
def test_cicids_loader_finds_attacks_at_the_end_of_the_file(tmp_path):
    # Attacks come last, as in the real files. Reading "the first N rows" would miss them all.
    cicids_csv(tmp_path / "tuesday.csv", ["BENIGN"] * 400 + ["SSH-Patator"] * 30)
    cicids_csv(tmp_path / "thursday.csv", ["BENIGN"] * 400 + ["Web Attack \x96 XSS"] * 10)
    (tmp_path / "._thursday.csv").write_bytes(b"\x00\x05\x16\x07 not a csv")  # macOS helper file

    df = load_cicids(tmp_path, max_rows=100)

    counts = df["label"].value_counts()
    assert len(df) == 100
    assert counts["BruteForce"] == 30 and counts["WebAttack"] == 10
    assert df["duration"].max() < 10  # microseconds were converted to seconds
    assert set(df["protocol_num"]) == {6, 17}  # DNS rows are recognised as UDP


def test_balanced_sample_keeps_rare_attacks():
    df = pd.DataFrame({"label": ["BENIGN"] * 9_000 + ["DDoS"] * 900 + ["Botnet"] * 20})
    counts = balanced_sample(df, 1_000)["label"].value_counts()
    assert counts.to_dict() == {"BENIGN": 500, "DDoS": 480, "Botnet": 20}


def test_unsw_loader_maps_labels(tmp_path):
    pd.DataFrame({
        "dur": [0.5, 1.0, 2.0], "proto": ["tcp", "udp", "tcp"], "state": ["FIN", "INT", "FIN"],
        "spkts": [6, 2, 8], "dpkts": [4, 0, 8], "sbytes": [500, 100, 900], "dbytes": [300, 0, 700],
        "synack": [0.1, 0, 0.2], "ackdat": [0.1, 0, 0.1], "attack_cat": ["Normal", "DoS", "Fuzzers"],
    }).to_csv(tmp_path / "unsw.csv", index=False)
    df = load_unsw(str(tmp_path / "unsw.csv"))
    assert sorted(df["label"]) == ["BENIGN", "DDoS"]  # Fuzzers has no matching class and is skipped
    assert set(FEATURES) <= set(df.columns)


# ------------------------------------------------------------------ models
def test_shipped_model_gets_unseen_real_flows_right():
    if not trainer.VALIDATION_PATH.exists():
        pytest.skip("model was not trained on CICIDS2017")
    table = pd.read_csv(trainer.VALIDATION_PATH)
    predictor.load(auto_train=False)
    guesses = [r["predicted_attack"] for r in predictor.predict_many(table.to_dict(orient="records"))]
    assert float(np.mean(table["label"] == guesses)) > 0.95


def test_batch_prediction_equals_single_prediction():
    predictor.load(auto_train=False)
    flows = [generate_flow() for _ in range(12)]
    assert predictor.predict_many(flows) == [predictor.predict(f) for f in flows]
    assert predictor.predict_many([]) == []


def test_nearest_normal_detector_finds_attack_between_normal_groups():
    rng = np.random.default_rng(3)
    normal = np.vstack([rng.normal(-4, .3, (300, 4)), rng.normal(4, .3, (300, 4))])
    model, threshold = trainer.fit_nearest_normal(normal)
    assert -model.score_samples(np.zeros((1, 4)))[0] > threshold       # in the gap: anomaly
    assert -model.score_samples(np.full((1, 4), 4.0))[0] < threshold   # inside a group: normal


# ------------------------------------------------------------------ behavioural analysis
def test_behavior_names_scanner_and_password_guesser():
    rows = [(f"192.168.1.{i}", "10.0.0.1", 443, 10, 900, False, False, 0, False) for i in range(2, 12)]
    rows += [("9.9.9.9", "10.0.0.1", port, 2, 80, True, True, 60, False) for port in range(1, 31)]
    rows += [("8.8.4.4", "10.0.0.2", 22, 40, 5000, True, False, 70, False) for _ in range(12)]
    result = analyze_hosts(rows)
    patterns = {h["ip"]: h for h in result["hosts"]}
    assert patterns["9.9.9.9"]["pattern"] == "Port sweeping"
    assert patterns["8.8.4.4"]["pattern"] == "Repeated login attempts"
    assert patterns["192.168.1.5"]["behavior_score"] == 0
    assert result["suspicious_hosts"] == 2
    assert analyze_hosts([])["hosts"] == []


# ------------------------------------------------------------------ API
def test_labelled_upload_reports_accuracy(client):
    h = login(client)
    sample = client.get("/api/detection/validation-file?rows=60", headers=h)
    if sample.status_code == 404:
        pytest.skip("model was not trained on CICIDS2017")
    r = client.post("/api/traffic/upload", headers=h, files={"file": ("s.csv", io.BytesIO(sample.content), "text/csv")})
    assert r.status_code == 200, r.text
    assert r.json()["labelled_rows"] == 60 and r.json()["correct_rows"] >= 50


def test_model_validation_and_example_flow(client):
    h = login(client, "viewer", "viewer-test-pass")
    result = client.get("/api/detection/validation", headers=h).json()
    if not result["flows"]:
        pytest.skip("model was not trained on CICIDS2017")
    assert result["accuracy"] > 0.95 and result["detection_rate"] > 0.95 and result["false_positive_rate"] < 0.05
    assert sum(c["flows"] for c in result["per_class"].values()) == result["flows"]
    example = client.get("/api/detection/example?label=PortScan", headers=h).json()
    assert example["real_data"] and example["flow"]["true_label"] == "PortScan" and "label" not in example["flow"]


def test_behavior_and_performance_endpoints(client):
    h = login(client, "viewer", "viewer-test-pass")
    assert client.get("/api/detection/behavior", headers=h).json()["hosts_analyzed"] > 0
    perf = client.get("/api/system/performance", headers=h).json()
    assert perf["requests_measured"] > 0 and perf["p95_ms"] >= perf["p50_ms"]
    for path in ("/api/system/performance", "/api/detection/behavior", "/api/detection/datasets"):
        assert client.get(path).status_code == 401


def test_retrain_never_replaces_real_model_with_synthetic(client, monkeypatch):
    calls = []
    monkeypatch.setattr(detection, "_retrain_job", lambda rows, chosen: (calls.append(chosen),
                                                                        detection._training.update(running=False)))
    monkeypatch.setattr(detection, "_uses_real_data", lambda: True)
    monkeypatch.setattr(trainer, "find_datasets", lambda *_: {})
    h = login(client)
    assert client.post("/api/detection/retrain", headers=h).status_code == 409
    monkeypatch.setattr(trainer, "find_datasets", lambda *_: {"cicids": ["a.csv"]})
    assert client.post("/api/detection/retrain", headers=h).status_code == 202
    assert calls == [{"cicids": ["a.csv"]}]
    assert client.post("/api/detection/retrain", headers=login(client, "viewer", "viewer-test-pass")).status_code == 403
