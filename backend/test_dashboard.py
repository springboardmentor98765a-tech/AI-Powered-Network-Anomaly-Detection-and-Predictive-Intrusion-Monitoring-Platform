import csv, os, tempfile
from datetime import datetime, timedelta, timezone
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db"
from fastapi.testclient import TestClient
from app import ai_detection
from app.main import app
from app.database import SessionLocal
from app.models import Role
from sqlalchemy import select

def login(c, email, pw):
    return c.post("/login", data={"email": email, "password": pw}, follow_redirects=False)

def test_requires_login():
    with TestClient(app) as c:
        r = c.get("/dashboard", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
        assert c.get("/api/dashboard").status_code == 401

def test_bad_login_is_generic():
    with TestClient(app) as c:
        a = login(c, "admin@demo.local", "wrong")
        b = login(c, "nobody@demo.local", "wrong")
        d = login(c, "old@demo.local", "Old@12345")  # inactive
        assert a.status_code == b.status_code == d.status_code == 401
        assert "Invalid credentials." in a.text and "Invalid credentials." in b.text and "Invalid credentials." in d.text

def test_admin_view():
    with TestClient(app) as c:
        assert login(c, "admin@demo.local", "Admin@123").status_code == 303
        j = c.get("/api/dashboard").json()
        assert [n["label"] for n in j["nav"]] == [
            "Dashboard", "Analytics Dashboard", "User Management", "Roles & Permissions", "Team Management",
            "Audit Logs", "Network Analysis", "Traffic Monitor", "Intrusion Prediction", "AI Detection Module",
            "Incident Management",
        ]
        assert j["stats"]["total_users"] == 5 and j["stats"]["active_users"] == 4
        assert j["stats"]["failed_logins_24h"] >= 3
        assert "Recent activity" in c.get("/dashboard").text
        assert c.get("/api/monitoring/notifications").status_code == 200

def test_lead_view():
    with TestClient(app) as c:
        login(c, "lead@demo.local", "Lead@123")
        j = c.get("/api/dashboard").json()
        assert j["stats"] is None and j["events"] is None
        assert "Audit Logs" not in [n["label"] for n in j["nav"]]
        assert "Analytics Dashboard" in [n["label"] for n in j["nav"]]
        assert "AI Detection Module" in [n["label"] for n in j["nav"]]
        assert "Incident Management" in [n["label"] for n in j["nav"]]
        assert len(j["teams"][0]["members"]) == 3
        assert c.get("/api/monitoring/alerts").status_code == 200
        assert c.get("/api/monitoring/notifications", params={
            "since": datetime.now(timezone.utc).isoformat(),
        }).status_code == 200

def test_analyst_view():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")
        j = c.get("/api/dashboard").json()
        assert [n["label"] for n in j["nav"]] == [
            "Dashboard", "Analytics Dashboard", "Network Analysis", "Traffic Monitor", "Intrusion Prediction",
            "AI Detection Module", "Network Activity",
        ]
        assert j["role_label"] == "Security Analyst"
        assert j["teams"][0]["member_count"] == 3 and j["teams"][0]["members"] == []
        html = c.get("/dashboard").text
        assert "Recent activity" not in html and "Roster" not in html
        assert 'href="/?page=analytics"' in html
        assert 'href="/?page=analysis"' in html
        assert 'href="/?page=traffic"' in html
        assert 'href="/?page=prediction"' in html
        assert 'href="/?page=ai-detection"' in html
        assert c.get("/monitoring/alerts").status_code == 403
        assert c.get("/api/monitoring/alerts").status_code == 403
        assert c.put("/api/monitoring/alerts/1/incident", json={
            "status": "investigating", "priority": "critical",
        }).status_code == 403
        assert c.get("/api/monitoring/notifications").status_code == 200

def test_logout():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")
        c.post("/logout", follow_redirects=False)
        assert c.get("/api/dashboard").status_code == 401


def test_react_auth_api_sets_and_clears_session_cookie():
    with TestClient(app) as c:
        response = c.post("/api/auth/login", json={
            "identifier": "analyst@demo.local",
            "password": "Analyst@123",
        })
        assert response.status_code == 200
        assert response.json()["user"]["email"] == "analyst@demo.local"
        assert "httponly" in response.headers["set-cookie"].lower()
        assert c.get("/api/auth/me").status_code == 200
        assert c.get("/api/dashboard").status_code == 200
        assert c.post("/api/auth/logout").json() == {"ok": True}
        assert c.get("/api/dashboard").status_code == 401


def test_public_registration_persists_analyst_and_rejects_duplicate_or_role_input():
    with TestClient(app) as c:
        response = c.post("/api/auth/register", json={
            "name": "New Member",
            "email": " New.Member@demo.local ",
            "password": "NewMember@123",
            "confirm_password": "NewMember@123",
            "role": "security_analyst",
        })
        assert response.status_code == 201
        assert response.json()["user"]["email"] == "new.member@demo.local"
        assert response.json()["user"]["roles"] == ["security_analyst"]
        assert "httponly" in response.headers["set-cookie"].lower()
        assert c.get("/api/auth/me").json()["user"]["name"] == "New Member"

        with SessionLocal() as db:
            from app.models import AuditLog, User
            member = db.scalar(select(User).where(User.email == "new.member@demo.local"))
            assert member is not None
            assert member.password_hash != "NewMember@123"
            assert [role.role_name for role in member.roles] == ["security_analyst"]
            actions = db.scalars(
                select(AuditLog.action)
                .where(AuditLog.actor_user_id == member.id)
                .order_by(AuditLog.id)
            ).all()
            assert actions[-2:] == ["user.create", "login"]

        duplicate = c.post("/api/auth/register", json={
            "name": "Duplicate Member",
            "email": "NEW.MEMBER@DEMO.LOCAL",
            "password": "NewMember@456",
            "confirm_password": "NewMember@456",
            "role": "security_analyst",
        })
        assert duplicate.status_code == 409
        mismatch = c.post("/api/auth/register", json={
            "name": "Mismatch Member",
            "email": "mismatch@demo.local",
            "password": "Mismatch@123",
            "confirm_password": "Mismatch@456",
            "role": "security_analyst",
        })
        assert mismatch.status_code == 400
        lead = c.post("/api/auth/register", json={
            "name": "Team Lead Member",
            "email": "public.lead@demo.local",
            "password": "PublicLead@123",
            "confirm_password": "PublicLead@123",
            "role": "team_lead",
        })
        assert lead.status_code == 201
        assert lead.json()["user"]["roles"] == ["team_lead"]
        role_attempt = c.post("/api/auth/register", json={
            "name": "Role Attempt",
            "email": "role.attempt@demo.local",
            "password": "RoleAttempt@123",
            "confirm_password": "RoleAttempt@123",
            "role": "administrator",
        })
        assert role_attempt.status_code == 400
        multiple_roles = c.post("/api/auth/register", json={
            "name": "Multiple Roles",
            "email": "multiple.roles@demo.local",
            "password": "MultipleRoles@123",
            "confirm_password": "MultipleRoles@123",
            "role": ["security_analyst", "team_lead"],
        })
        assert multiple_roles.status_code == 422


def test_login_accepts_username():
    with TestClient(app) as c:
        response = c.post("/login", data={"username": "Asha Admin", "password": "Admin@123"},
                           follow_redirects=False)
        assert response.status_code == 303

def test_admin_management_pages():
    with TestClient(app) as c:
        login(c, "admin@demo.local", "Admin@123")
        for path in ("/admin/users", "/admin/roles", "/teams", "/admin/audit-logs"):
            response = c.get(path)
            assert response.status_code == 200, (path, response.text)
            assert 'href="/?page=analytics"' in response.text
            assert 'href="/?page=analysis"' in response.text
            assert 'href="/?page=traffic"' in response.text
            assert 'href="/?page=prediction"' in response.text
            assert "/static/style.css?v=2" in response.text
            assert 'class="nav-link' in response.text

def test_management_access_is_role_protected():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")
        assert c.get("/admin/users").status_code == 403
        assert c.get("/admin/roles").status_code == 403
        assert c.get("/admin/audit-logs").status_code == 403
        assert c.get("/teams").status_code == 403

def test_team_lead_can_manage_team_page_only():
    with TestClient(app) as c:
        login(c, "lead@demo.local", "Lead@123")
        assert c.get("/teams").status_code == 200
        assert c.get("/admin/users").status_code == 403

def test_dataset_pages_show_bounded_csv_data():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")
        summary = c.get("/api/monitoring/summary")
        assert summary.status_code == 200
        overview = summary.json()
        assert overview["source"] == "CIC-IDS 2018 full CSV"
        assert overview["scanned"] > 50000
        assert overview["total_flows"] == overview["scanned"]
        assert overview["available_labels"]
        assert overview["records"]
        preview = c.get("/api/monitoring/summary?sampled=true")
        assert preview.status_code == 200
        preview_payload = preview.json()
        assert preview_payload["scope"] == "sample"
        assert preview_payload["scanned"] <= 50_000
        assert preview_payload["total_flows"] == preview_payload["scanned"]
        assert preview_payload["source"].startswith("CIC-IDS 2018 first")
        selected_label = overview["available_labels"][0]
        filtered = c.get(
            "/api/monitoring/summary",
            params={"label": selected_label},
        ).json()
        assert all(record["label"] == selected_label for record in filtered["records"])
        assert filtered["total_flows"] <= overview["total_flows"]
        threats = c.get("/api/monitoring/summary?threats_only=true").json()
        assert threats["benign_flows"] == 0
        assert threats["total_flows"] < overview["total_flows"]
        activity = c.get("/monitoring/activity")
        alerts = c.get("/monitoring/alerts")
        assert activity.status_code == 200
        assert alerts.status_code == 403
        assert "Read-only CIC-IDS 2018 demonstration" in activity.text
        assert "50,000" in activity.text

def test_admin_can_manage_users_roles_and_teams():
    with SessionLocal() as db:
        analyst_role = db.scalar(select(Role).where(Role.role_name == "security_analyst"))
        lead_role = db.scalar(select(Role).where(Role.role_name == "team_lead"))
        analyst_role_id, lead_role_id = analyst_role.id, lead_role.id
    with TestClient(app) as c:
        login(c, "admin@demo.local", "Admin@123")
        created = c.post("/admin/users", data={
            "name": "Workflow User", "email": "workflow@demo.local",
            "password": "Workflow@123", "role_id": analyst_role_id,
        }, follow_redirects=False)
        assert created.status_code == 303
        with SessionLocal() as db:
            from app.models import User
            member = db.scalar(select(User).where(User.email == "workflow@demo.local"))
            member_id = member.id
        assert c.post(f"/admin/users/{member_id}/update",
                      data={"name": "Updated Workflow User", "email": "updated@demo.local"},
                      follow_redirects=False).status_code == 303
        assert c.post("/admin/roles/assign", data={
            "user_id": member_id, "role_id": lead_role_id, "operation": "assign",
        }, follow_redirects=False).status_code == 303
        assert c.post("/admin/roles/assign", data={
            "user_id": member_id, "role_id": lead_role_id, "operation": "remove",
        }, follow_redirects=False).status_code == 303
        assert c.post("/teams", data={"name": "Workflow Team", "description": "Test"},
                      follow_redirects=False).status_code == 303
        with SessionLocal() as db:
            from app.models import Team
            team_id = db.scalar(select(Team).where(Team.team_name == "Workflow Team")).id
        assert c.post(f"/teams/{team_id}/members", data={"user_id": member_id},
                      follow_redirects=False).status_code == 303
        assert c.post(f"/teams/{team_id}/members/{member_id}/remove",
                      follow_redirects=False).status_code == 303
        assert c.post(f"/admin/users/{member_id}/status", data={"status": "inactive"},
                      follow_redirects=False).status_code == 303


def test_network_analysis_and_traffic_api():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")

        summary = c.get("/api/monitoring/summary")
        behavior = c.get("/api/monitoring/behavior", params={"page": 1, "protocol": "TCP"})
        suspicious = c.get("/api/monitoring/suspicious-activity")
        patterns = c.get("/api/monitoring/patterns")
        anomalies = c.get("/api/monitoring/anomaly-classification")
        traffic = c.get("/api/monitoring/traffic", params={"protocol": "TCP"})

        assert summary.status_code == 200
        assert behavior.status_code == 200
        assert behavior.json()["rows"]
        assert suspicious.status_code == 200
        assert patterns.status_code == 200
        assert anomalies.status_code == 200
        assert traffic.status_code == 200
        payload = traffic.json()
        assert payload["total_flows"] > 0
        assert payload["total_packets"] >= 0
        assert payload["protocol_distribution"]
        assert payload["top_src_ips"] and payload["top_dst_ips"]
        assert payload["filters_applied"]["protocol"] == "tcp"
        assert c.get("/api/monitoring/behavior", params={"page": 0}).status_code == 422

        suspicious_rows = suspicious.json()["rows"]
        assert suspicious_rows
        sample = suspicious_rows[0]
        filtered_suspicious = c.get("/api/monitoring/suspicious-activity", params={
            "label": sample["label"],
            "risk": sample["risk"],
            "protocol": sample["protocol"],
            "port": sample["dst_port"],
        }).json()
        assert filtered_suspicious["rows"]
        assert all(
            row["label"] == sample["label"]
            and row["risk"] == sample["risk"]
            and row["protocol"] == sample["protocol"]
            and row["dst_port"] == sample["dst_port"]
            for row in filtered_suspicious["rows"]
        )

        filtered_patterns = c.get(
            "/api/monitoring/patterns", params={"protocol": "TCP"}
        ).json()
        assert all(item["protocol"] == "TCP" for item in filtered_patterns["common_protocols"])
        assert all(item["protocol"] == "TCP" for item in filtered_patterns["regular_flows"])
        empty_patterns = c.get(
            "/api/monitoring/patterns", params={"q": "no-such-baseline-record"}
        ).json()
        assert empty_patterns["total_benign"] == 0
        assert empty_patterns["regular_flows"] == []


def test_sgd_intrusion_prediction_and_forecast_are_separate(tmp_path, monkeypatch):
    from app import monitoring

    dataset = tmp_path / "small-cic.csv"
    fields = [
        "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts",
        "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Flow Byts/s",
        "Flow Pkts/s", "Label",
    ]
    with dataset.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for index in range(400):
            is_attack = (index // 20) % 2 == 1
            writer.writerow({
                "Dst Port": "21" if is_attack else "80",
                "Protocol": "6",
                "Timestamp": f"01-01-2018 {index // 60:02d}:{index % 60:02d}:00",
                "Flow Duration": "10000" if is_attack else "100",
                "Tot Fwd Pkts": "30" if is_attack else "2",
                "Tot Bwd Pkts": "20" if is_attack else "1",
                "TotLen Fwd Pkts": "15000" if is_attack else "200",
                "TotLen Bwd Pkts": "12000" if is_attack else "100",
                "Flow Byts/s": "25000" if is_attack else "100",
                "Flow Pkts/s": "200" if is_attack else "3",
                "Label": "FTP-BruteForce" if is_attack else "Benign",
            })

    monkeypatch.setattr(monitoring, "DATASET_PATH", dataset)
    monitoring._sgd_model_bundle_cached.cache_clear()
    monitoring._read_full_dataset_summary_cached.cache_clear()
    monitoring._read_dataset_sample.cache_clear()
    monitoring._read_dataset_sample_summary.cache_clear()
    monitoring._synthetic_ip_counts.cache_clear()
    try:
        with TestClient(app) as c:
            assert c.get("/api/monitoring/prediction").status_code == 401
            flow_input = {
                "protocol": 6,
                "dst_port": 21,
                "flow_duration": 10000,
                "tot_fwd_pkts": 30,
                "tot_bwd_pkts": 20,
                "tot_len_fwd_pkts": 15000,
                "tot_len_bwd_pkts": 12000,
                "flow_byts_s": 25000,
                "flow_pkts_s": 200,
            }
            assert c.post(
                "/api/monitoring/prediction/score", json=flow_input,
            ).status_code == 401
            login(c, "analyst@demo.local", "Analyst@123")

            prediction = c.get("/api/monitoring/prediction")
            assert prediction.status_code == 200
            model = prediction.json()
            assert model["is_trained_model"] is True
            assert model["method"].startswith("SGD logistic classifier")
            assert model["dataset_flows"] == 400
            assert model["training_flows"] + model["holdout_flows"] == 400
            assert "forecasts" not in model
            assert model["sample_predictions"]
            assert all(
                0 <= row["attack_probability_pct"] <= 100
                and 0 <= row["risk_score"] <= 100
                for row in model["sample_predictions"]
            )
            assert set(model["validation"]) == {
                "accuracy_pct", "precision_pct", "recall_pct", "f1_pct",
            }

            score = c.post("/api/monitoring/prediction/score", json=flow_input)
            assert score.status_code == 200
            score_data = score.json()
            assert score_data["predicted_class"] in {"Attack", "Benign"}
            assert 0 <= score_data["attack_probability_pct"] <= 100
            assert 0 <= score_data["risk_score"] <= 100
            assert score_data["risk_tier"] in {"dangerous", "moderate", "mistake"}
            assert score_data["next_outlook"] and score_data["recommended_action"]
            assert "not a forecast of future network traffic" in score_data["note"]
            assert c.post(
                "/api/monitoring/prediction/score",
                json={**flow_input, "flow_duration": -1},
            ).status_code == 422

            forecast = c.get("/api/monitoring/forecast")
            assert forecast.status_code == 200
            forecast_data = forecast.json()
            assert forecast_data["is_trained_model"] is False
            assert "sample_predictions" not in forecast_data
            assert len(forecast_data["forecasts"]) == forecast_data["forecast_horizon_hours"] == 6
            assert forecast_data["threat_labels"]
            assert all(
                0 <= point["attack_probability_pct"] <= 100
                and 0 <= point["risk_score"] <= 100
                and point["projected_threat_flows"] <= point["projected_flows"]
                for point in forecast_data["forecasts"]
            )

            traffic_preview = c.get("/api/monitoring/traffic", params={
                "sampled": "true", "protocol": "TCP", "port": "21",
            })
            assert traffic_preview.status_code == 200
            preview_data = traffic_preview.json()
            assert preview_data["scope"] == "sample"
            assert preview_data["scanned"] == 400
            assert preview_data["protocol_distribution"] == [{"protocol": "TCP", "count": 200}]

            traffic = c.get("/api/monitoring/traffic", params={
                "protocol": "TCP", "port": "21",
            })
            assert traffic.status_code == 200
            traffic_data = traffic.json()
            assert traffic_data["scope"] == "full"
            assert traffic_data["scanned"] == 400
            assert traffic_data["total_flows"] == 400
            assert traffic_data["protocol_distribution"] == [{"protocol": "TCP", "count": 200}]
            assert traffic_data["top_ports"] == [{"port": "21", "count": 200}]

            for email, password in (
                ("lead@demo.local", "Lead@123"),
                ("admin@demo.local", "Admin@123"),
            ):
                c.post("/api/auth/logout")
                assert login(c, email, password).status_code == 303
                assert c.get("/api/monitoring/traffic").status_code == 200
    finally:
        monitoring._sgd_model_bundle_cached.cache_clear()
        monitoring._read_full_dataset_summary_cached.cache_clear()
        monitoring._read_dataset_sample.cache_clear()
        monitoring._read_dataset_sample_summary.cache_clear()
        monitoring._synthetic_ip_counts.cache_clear()


def test_suspicious_report_workflow():
    with TestClient(app) as c:
        login(c, "analyst@demo.local", "Analyst@123")
        report_body = {
            "flow_id": 123,
            "flow_snapshot": {
                "label": "PortScan", "dst_port": "22", "protocol": "TCP", "risk": "moderate",
            },
            "reason": "Unexpected service scan",
        }
        created = c.post("/api/monitoring/reports", json=report_body)
        assert created.status_code == 200
        report_id = created.json()["id"]

        own_reports = c.get("/api/monitoring/reports")
        assert own_reports.status_code == 200
        assert any(
            r["id"] == report_id
            and r["status"] == "pending"
            and r["flow_snapshot"]["risk"] == "moderate"
            for r in own_reports.json()
        )

        c.post("/api/auth/logout")
        login(c, "lead@demo.local", "Lead@123")
        lead_reports = c.get("/api/monitoring/reports")
        assert any(
            r["id"] == report_id and r["status"] == "pending"
            for r in lead_reports.json()
        )
        assert c.post("/api/monitoring/reports", json=report_body).status_code == 403
        since = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        action = c.post(f"/api/monitoring/reports/{report_id}/action", json={
            "action": "take_action",
            "note": "Escalated for investigation",
        })
        assert action.status_code == 200
        assert action.json()["status"] == "actioned"
        assert c.post(f"/api/monitoring/reports/{report_id}/action", json={
            "action": "dismiss",
        }).status_code == 409

        c.post("/api/auth/logout")
        login(c, "analyst@demo.local", "Analyst@123")
        updated_reports = c.get("/api/monitoring/reports").json()
        updated = next(report for report in updated_reports if report["id"] == report_id)
        assert updated["status"] == "actioned"
        assert updated["lead_note"] == "Escalated for investigation"
        notifications = c.get("/api/monitoring/notifications", params={"since": since}).json()["notifications"]
        assert any(
            notification["kind"] == "report_review"
            and "action taken" in notification["message"]
            for notification in notifications
        )
        recent = c.get("/api/monitoring/notifications").json()["notifications"]
        assert any(notification["kind"] == "report_review" for notification in recent)


def test_alert_incident_triage_workflow(tmp_path, monkeypatch):
    from app import monitoring
    from app.models import AlertIncident, AuditLog, User

    dataset = tmp_path / "alerts.csv"
    fields = ["Dst Port", "Protocol", "Timestamp", "TotLen Fwd Pkts", "TotLen Bwd Pkts",
              "Tot Fwd Pkts", "Tot Bwd Pkts", "Label"]
    with dataset.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerow({"Dst Port": "80", "Protocol": "6", "Timestamp": "14-02-2018 08:31",
                         "Label": "Benign"})
        writer.writerow({"Dst Port": "21", "Protocol": "6", "Timestamp": "14-02-2018 08:32",
                         "TotLen Fwd Pkts": "100", "Tot Fwd Pkts": "3", "Label": "DDoS"})

    monkeypatch.setattr(monitoring, "DATASET_PATH", dataset)
    monitoring._read_dataset_sample.cache_clear()
    try:
        with TestClient(app) as c:
            assert c.get("/api/monitoring/alerts").status_code == 401
            login(c, "analyst@demo.local", "Analyst@123")
            assert c.get("/api/monitoring/alerts").status_code == 403
            assert c.put("/api/monitoring/alerts/1/incident", json={
                "status": "investigating", "priority": "critical",
            }).status_code == 403
            c.post("/api/auth/logout")
            login(c, "lead@demo.local", "Lead@123")
            payload = c.get("/api/monitoring/alerts").json()
            assert payload["source"] == "CIC-IDS 2018 historical dataset sample"
            assert payload["scanned"] == 2
            assert payload["summary"]["total"] == 1
            alert = payload["alerts"][0]
            assert alert["id"] == 1 and alert["status"] == "open"
            assert alert["priority"] == "high"
            assignee = next(person for person in payload["assignees"] if person["name"] == "Arun Analyst")
            assert all(set(person["roles"]).issubset({"security_analyst", "team_lead"})
                       for person in payload["assignees"])
            assert len({person["id"] for person in payload["assignees"]}) == len(payload["assignees"])
            with SessionLocal() as db:
                admin_id = db.query(User).filter_by(email="admin@demo.local").one().id
            assert c.put("/api/monitoring/alerts/1/incident", json={
                "status": "open", "priority": "high",
                "assignment": "select_user", "assigned_to_id": admin_id,
            }).status_code == 400
            since = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
            updated = c.put("/api/monitoring/alerts/1/incident", json={
                "status": "investigating",
                "priority": "critical",
                "assignment": "select_user",
                "assigned_to_id": assignee["id"],
                "note": "Validate related flows",
            })
            assert updated.status_code == 200
            assert updated.json()["status"] == "investigating"
            assert updated.json()["priority"] == "critical"
            lead_notifications = c.get(
                "/api/monitoring/notifications", params={"since": since},
            ).json()["notifications"]
            assert not any(notification["kind"].startswith("incident_") for notification in lead_notifications)
            assert not any(notification["kind"] == "high_priority_incident" for notification in lead_notifications)

            refreshed = c.get("/api/monitoring/alerts").json()["alerts"][0]
            assert refreshed["status"] == "investigating"
            assert refreshed["priority"] == "critical"
            assert refreshed["assigned_to_id"] == assignee["id"]
            assert refreshed["assigned_to"] == "Arun Analyst"
            assert refreshed["note"] == "Validate related flows"
            assert c.put("/api/monitoring/alerts/0/incident", json={
                "status": "resolved", "priority": "low",
            }).status_code == 404
            assert c.put("/api/monitoring/alerts/1/incident", json={
                "status": "resolved", "priority": "critical",
                "assignment": "keep",
            }).status_code == 422
            assert c.put("/api/monitoring/alerts/1/incident", json={
                "status": "invalid", "priority": "low",
            }).status_code == 422

            with SessionLocal() as db:
                incident = db.query(AlertIncident).filter_by(flow_id=1).one()
                assert incident.status == "investigating"
                assert db.query(AuditLog).filter_by(action="alert.incident.update").count() == 1

            c.post("/api/auth/logout")
            login(c, "analyst@demo.local", "Analyst@123")
            notifications = c.get(
                "/api/monitoring/notifications", params={"since": since},
            ).json()["notifications"]
            assert any(
                notification["kind"] == "incident_assigned"
                and "assigned to you" in notification["message"]
                for notification in notifications
            )
            c.post("/api/auth/logout")
            login(c, "meera@demo.local", "Analyst@123")
            private_notifications = c.get(
                "/api/monitoring/notifications", params={"since": since},
            ).json()["notifications"]
            assert not any(notification["kind"].startswith("incident_") for notification in private_notifications)
            assert not any(notification["kind"] == "high_priority_incident" for notification in private_notifications)

            c.post("/api/auth/logout")
            login(c, "lead@demo.local", "Lead@123")
            resolved = c.put("/api/monitoring/alerts/1/incident", json={
                "status": "resolved",
                "priority": "critical",
                "assignment": "keep",
                "resolution_message": "Traffic was blocked and the host was verified clean.",
            })
            assert resolved.status_code == 200
            c.post("/api/auth/logout")
            login(c, "analyst@demo.local", "Analyst@123")
            resolution_notifications = c.get(
                "/api/monitoring/notifications", params={"since": since},
            ).json()["notifications"]
            assert any(
                notification["kind"] == "incident_resolved"
                and notification["message"] == "Traffic was blocked and the host was verified clean."
                for notification in resolution_notifications
            )
            with SessionLocal() as db:
                incident = db.query(AlertIncident).filter_by(flow_id=1).one()
                assert incident.status == "resolved"
                assert db.query(AuditLog).filter_by(action="alert.incident.update").count() == 2
            c.post("/api/auth/logout")
            login(c, "admin@demo.local", "Admin@123")
            assert c.get("/api/monitoring/alerts").status_code == 200
    finally:
        monitoring._read_dataset_sample.cache_clear()


def _write_unsw_split(path, rows):
    headers = [
        "id", "dur", "proto", "service", "state", "spkts", "dpkts",
        "sbytes", "dbytes", "attack_cat", "label",
    ]
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(headers)
        for index in range(rows):
            label = int(index % 3 != 0)
            category = "Normal" if label == 0 else ("DoS" if index % 2 else "Exploits")
            writer.writerow([
                index + 1,
                (index % 9) / 10,
                "tcp" if index % 2 else "udp",
                "http" if index % 3 else "-",
                "CON" if index % 4 else "FIN",
                index % 11 + 1,
                index % 7 + 1,
                index * 10 + 1,
                index * 3 + 2,
                category,
                label,
            ])


def _clear_ai_detection_caches():
    ai_detection._load_dataset_metadata_cached.cache_clear()
    ai_detection._load_dataset_cached.cache_clear()
    ai_detection._behavior_summary_cached.cache_clear()
    ai_detection._train_suite_cached.cache_clear()
    ai_detection._TRAINED_RESULTS.clear()


def test_ai_detection_module_is_available_to_all_monitoring_roles(tmp_path, monkeypatch):
    training = tmp_path / "training-set.csv"
    testing = tmp_path / "testing-set.csv"
    _write_unsw_split(training, 60)
    _write_unsw_split(testing, 30)
    monkeypatch.setattr(ai_detection, "TRAINING_PATH", training)
    monkeypatch.setattr(ai_detection, "TESTING_PATH", testing)
    _clear_ai_detection_caches()
    try:
        with TestClient(app) as c:
            assert c.get("/api/ai-detection/overview").status_code == 401
            for email, password in (
                ("admin@demo.local", "Admin@123"),
                ("lead@demo.local", "Lead@123"),
                ("analyst@demo.local", "Analyst@123"),
            ):
                assert login(c, email, password).status_code == 303
                dashboard = c.get("/api/dashboard").json()
                assert "AI Detection Module" in [item["label"] for item in dashboard["nav"]]
                overview = c.get("/api/ai-detection/overview")
                assert overview.status_code == 200
                assert overview.json()["training_rows"] == 60
                assert overview.json()["testing_rows"] == 30
                assert overview.json()["feature_count"] == 8
                c.post("/logout", follow_redirects=False)
    finally:
        _clear_ai_detection_caches()


def test_ai_detection_training_and_behavior_endpoints(tmp_path, monkeypatch):
    training = tmp_path / "training-set.csv"
    testing = tmp_path / "testing-set.csv"
    _write_unsw_split(training, 90)
    _write_unsw_split(testing, 45)
    monkeypatch.setattr(ai_detection, "TRAINING_PATH", training)
    monkeypatch.setattr(ai_detection, "TESTING_PATH", testing)
    _clear_ai_detection_caches()
    try:
        with TestClient(app) as c:
            assert login(c, "admin@demo.local", "Admin@123").status_code == 303
            behavior = c.get("/api/ai-detection/behavior")
            assert behavior.status_code == 200
            assert behavior.json()["total_flows"] == 135
            assert {item["name"] for item in behavior.json()["categories"]} == {
                "Normal", "DoS", "Exploits",
            }

            response = c.post("/api/ai-detection/train", json={
                "target": "binary",
                "force": True,
            })
            assert response.status_code == 200
            result = response.json()
            assert result["training_rows"] == 90
            assert result["testing_rows"] == 45
            assert len(result["models"]) == 5
            assert result["best_model"]["id"] in {model["id"] for model in result["models"]}
            assert result["highest_accuracy_model"]["id"] in {model["id"] for model in result["models"]}
            assert result["clustering"]["name"] == "MiniBatch K-Means"
            assert result["sample_predictions"]
            assert set(result["sample_predictions"][0]["predictions"]) == {
                model["id"] for model in result["models"]
            }
            assert c.get("/api/ai-detection/results?target=binary").json()["available"] is True

            category_response = c.post("/api/ai-detection/train", json={
                "target": "attack_category",
                "force": True,
            })
            assert category_response.status_code == 200
            category_result = category_response.json()
            assert category_result["target"] == "attack_category"
            assert set(category_result["models"][0]["labels"]) == {
                "Normal", "DoS", "Exploits",
            }
    finally:
        _clear_ai_detection_caches()
