def sample_alert(score=82):
    return {"title":"Port scan indicator","description":"Several destination ports were contacted in the capture window.","category":"Port-scan pattern","risk_score":score,"source_ip":"203.0.113.10","destination_ip":"192.0.2.8","evidence":["12 distinct destination ports observed"]}


def test_ingest_creates_critical_alert_incident_and_notifications(client, admin_headers):
    response = client.post("/alerts/ingest", json=sample_alert(), headers=admin_headers)
    assert response.status_code == 200
    alert = response.json()
    assert alert["severity"] == "Critical"
    assert alert["occurrences"] == 1
    assert alert["incident_id"]
    assert client.get("/incidents", headers=admin_headers).json()[0]["alert_id"] == alert["id"]
    assert len(client.get("/notifications", headers=admin_headers).json()) >= 1


def test_correlates_same_source_and_category_instead_of_duplicate(client, analyst_headers):
    first = client.post("/alerts/ingest", json=sample_alert(58), headers=analyst_headers).json()
    second = client.post("/alerts/ingest", json=sample_alert(82), headers=analyst_headers).json()
    assert first["id"] == second["id"]
    assert second["severity"] == "Critical"
    assert second["occurrences"] == 1  # within the one-minute correlation window


def test_viewer_can_read_but_cannot_create_or_acknowledge(client, viewer_headers, admin_headers):
    alert = client.post("/alerts/ingest", json=sample_alert(), headers=admin_headers).json()
    assert client.get("/alerts", headers=viewer_headers).status_code == 200
    assert client.post("/alerts/ingest", json=sample_alert(), headers=viewer_headers).status_code == 403
    assert client.patch(f"/alerts/{alert['id']}/acknowledge", headers=viewer_headers).status_code == 403


def test_analyst_acknowledges_and_adds_incident_note(client, analyst_headers):
    alert = client.post("/alerts/ingest", json=sample_alert(55), headers=analyst_headers).json()
    acknowledged = client.patch(f"/alerts/{alert['id']}/acknowledge", headers=analyst_headers)
    assert acknowledged.status_code == 200
    incident = client.get("/incidents", headers=analyst_headers).json()[0]
    note = client.post(f"/incidents/{incident['id']}/notes", json={"note":"Reviewed the source and destination activity."}, headers=analyst_headers)
    assert note.status_code == 200
    assert note.json()["note"].startswith("Reviewed")


def test_severity_bands(client, admin_headers):
    for score, expected in [(20,"Medium"),(50,"High"),(75,"Critical")]:
        payload=sample_alert(score); payload["source_ip"]=f"203.0.113.{score}"
        result=client.post("/alerts/ingest",json=payload,headers=admin_headers)
        assert result.status_code==200
        assert result.json()["severity"]==expected


def test_viewer_cannot_list_incident_management_records(client, viewer_headers, admin_headers):
    client.post("/alerts/ingest", json=sample_alert(82), headers=admin_headers)
    assert client.get("/incidents", headers=viewer_headers).status_code == 403
