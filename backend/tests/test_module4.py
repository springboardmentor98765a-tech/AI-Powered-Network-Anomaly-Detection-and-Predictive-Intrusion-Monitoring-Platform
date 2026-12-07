
import pytest

from app.services.module4_prediction import load_model


def get_valid_features():
    """Build a complete test input using the model's actual feature order."""
    bundle = load_model()
    return {
        feature: 0.0
        for feature in bundle["feature_columns"]
    }


def test_module4_model_info_admin(client, admin_headers):
    response = client.get(
        "/module4/model-info",
        headers=admin_headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["feature_count"] == 78
    assert data["model_name"] == "SGD Logistic Regression"


def test_module4_model_info_analyst(client, analyst_headers):
    response = client.get(
        "/module4/model-info",
        headers=analyst_headers,
    )

    assert response.status_code == 200


def test_module4_viewer_forbidden(client, viewer_headers):
    response = client.get(
        "/module4/model-info",
        headers=viewer_headers,
    )

    assert response.status_code == 403


def test_module4_unauthenticated_forbidden(client):
    response = client.get("/module4/model-info")

    assert response.status_code in (401, 403)


def test_module4_prediction_rejects_missing_features(
    client,
    admin_headers,
):
    response = client.post(
        "/module4/predict",
        headers=admin_headers,
        json={"features": {"destination_port": 443}},
    )

    assert response.status_code == 422
    assert "Missing" in response.json()["detail"]


def test_module4_prediction_with_valid_features(
    client,
    analyst_headers,
):
    response = client.post(
        "/module4/predict",
        headers=analyst_headers,
        json={"features": get_valid_features()},
    )

    assert response.status_code == 200

    data = response.json()
    assert data["prediction"] in ("ATTACK", "BENIGN")
    assert 0 <= data["attack_probability"] <= 100
    assert 0 <= data["benign_probability"] <= 100
    assert data["feature_count"] == 78


def test_module4_risk_formula(
    client,
    admin_headers,
    monkeypatch,
):
    import app.api.routes.module4 as module4

    monkeypatch.setattr(
        module4,
        "predict_attack",
        lambda features: {
            "prediction": "ATTACK",
            "attack_probability": 80.0,
            "benign_probability": 20.0,
        },
    )

    monkeypatch.setattr(
        module4,
        "build_intrusion_forecast",
        lambda minutes: {
            "recurrence_score": 50.0,
            "recurrence_level": "Moderate",
        },
    )

    response = client.post(
        "/module4/risk",
        headers=admin_headers,
        json={
            "features": {},
            "anomaly_score": 40,
        },
    )

    assert response.status_code == 200

    data = response.json()

    # 70% of 80 + 20% of 40 + 10% of 50 = 69
    assert data["risk_score"] == 69.0
    assert data["risk_category"] == "High"


def test_module4_risk_rejects_invalid_anomaly_score(
    client,
    admin_headers,
):
    response = client.post(
        "/module4/risk",
        headers=admin_headers,
        json={
            "features": {},
            "anomaly_score": 120,
        },
    )

    assert response.status_code == 422


def test_module4_forecast_endpoint(
    client,
    analyst_headers,
    monkeypatch,
):
    import app.api.routes.module4 as module4

    monkeypatch.setattr(
        module4,
        "build_intrusion_forecast",
        lambda minutes: {
            "window_minutes": minutes,
            "captured_packets": 0,
            "recurrence_score": 0.0,
            "recurrence_level": "Insufficient history",
            "repeated_patterns": [],
        },
    )

    response = client.get(
        "/module4/forecast?minutes=60",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.json()["window_minutes"] == 60


def test_module4_forecast_rejects_invalid_window(
    client,
    admin_headers,
):
    response = client.get(
        "/module4/forecast?minutes=10",
        headers=admin_headers,
    )

    assert response.status_code == 422
