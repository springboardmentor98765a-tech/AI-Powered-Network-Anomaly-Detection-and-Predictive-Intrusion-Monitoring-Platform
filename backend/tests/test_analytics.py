
def _alert(title, category, source_ip, score):
    return {
        "title": title,
        "description": "Persisted indicator for analytics verification.",
        "category": category,
        "risk_score": score,
        "source_ip": source_ip,
        "destination_ip": "192.0.2.20",
        "evidence": ["Test evidence"],
    }


def test_security_intelligence_returns_historical_analytics(client, admin_headers):
    first = client.post(
        "/alerts/ingest",
        json=_alert("Port scan indicator", "Port-scan pattern", "203.0.113.20", 82),
        headers=admin_headers,
    )
    second = client.post(
        "/alerts/ingest",
        json=_alert("Repeated flow indicator", "Repeated connection pattern", "203.0.113.21", 55),
        headers=admin_headers,
    )
    assert first.status_code == 200
    assert second.status_code == 200

    response = client.get("/analytics/intelligence?days=7", headers=admin_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["summary"]["detections"] == 2
    assert data["summary"]["critical"] == 1
    assert data["summary"]["high"] == 1
    assert len(data["attack_trend"]) == 7
    assert data["category_distribution"][0]["category"] in {
        "Port-scan pattern", "Repeated connection pattern"
    }
    assert data["top_sources"]
    assert "traffic_history" in data["methodology"]


def test_security_intelligence_allows_viewer_read_only(client, admin_headers, viewer_headers):
    client.post(
        "/alerts/ingest",
        json=_alert("Critical indicator", "Port-scan pattern", "203.0.113.30", 90),
        headers=admin_headers,
    )
    response = client.get("/analytics/intelligence?days=30", headers=viewer_headers)
    assert response.status_code == 200
    assert response.json()["summary"]["detections"] == 1


def test_security_intelligence_validates_period(client, admin_headers):
    response = client.get("/analytics/intelligence?days=14", headers=admin_headers)
    assert response.status_code == 422


def test_security_intelligence_requires_authentication(client):
    response = client.get("/analytics/intelligence?days=7")
    assert response.status_code == 401
