import asyncio
import threading
import time
from fastapi.testclient import TestClient
from app.main import app
from app.db.init_db import init_db
from app.db.session import SessionLocal
from app.models.alert import UserNotificationPreference
from app.core.config import settings
import local_smtp_inbox


def run_module5_tests():
    print("=" * 60)
    print("RUNNING MODULE 5 (ALERT MANAGEMENT) AUTOMATED TESTS")
    print("=" * 60)

    init_db()

    with TestClient(app) as client:
        # Authenticate Admin, Team Lead, and Security Analyst
        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "admin",
            "password": "Admin@NetShield2026!",
        })
        assert res.status_code == 200, f"Admin login failed: {res.text}"
        admin_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "lead_sarah",
            "password": "Lead@NetShield2026!",
        })
        assert res.status_code == 200, f"Lead login failed: {res.text}"
        lead_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "analyst_alex",
            "password": "Analyst@NetShield2026!",
        })
        assert res.status_code == 200, f"Analyst login failed: {res.text}"
        analyst_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        # 1. Overview Metrics
        res = client.get("/api/v1/alerts/overview", headers=admin_headers)
        assert res.status_code == 200, f"Alerts overview failed: {res.text}"
        ov = res.json()
        assert ov["total_alerts"] >= 5
        assert ov["critical_priority_count"] >= 1
        assert ov["notifications_sent_count"] >= 1
        print(
            f"[PASS] 1. Alerts Overview: Total={ov['total_alerts']}, Critical={ov['critical_priority_count']}, "
            f"Notifications={ov['notifications_sent_count']}"
        )

        # 2. Prioritized Threat Alerts (sorted by Intrusion Prediction risk score)
        res = client.get("/api/v1/alerts", headers=analyst_headers)
        assert res.status_code == 200, f"List alerts failed: {res.text}"
        alerts = res.json()
        assert len(alerts) >= 5
        scores = [a["risk_score_100"] for a in alerts]
        assert scores == sorted(scores, reverse=True), "Alerts must be prioritized descending by risk score"
        assert all("Intrusion Prediction" in a["risk_source_note"] for a in alerts)
        print(f"[PASS] 2. Alert Prioritization: Verified {len(alerts)} alerts sorted descending by Intrusion Prediction risk score")

        # 3. Encrypted User Notification Preferences (Email / Mobile / Both)
        res = client.put(
            "/api/v1/alerts/preferences",
            headers=analyst_headers,
            json={
                "email": "alex.secure@netshield.ai",
                "mobile_number": "+1-555-0192",
                "preferred_channel": "BOTH",
                "push_enabled": True,
                "min_priority_for_push": "LOW",
            },
        )
        assert res.status_code == 200, f"Update preferences failed: {res.text}"
        pref = res.json()
        assert pref["masked_email"] == "a***@netshield.ai"
        assert pref["masked_mobile"] == "***-***-0192"
        assert pref["preferred_channel"] == "BOTH"

        # Verify raw DB values are encrypted (not stored in plaintext)
        db = SessionLocal()
        try:
            db_pref = db.query(UserNotificationPreference).filter(
                UserNotificationPreference.user_id == pref["user_id"]
            ).first()
            assert db_pref is not None
            assert db_pref.encrypted_email != "alex.secure@netshield.ai"
            assert db_pref.encrypted_mobile != "+1-555-0192"
        finally:
            db.close()
        print("[PASS] 3. Encrypted Notification Preferences: Verified Email + Mobile encrypted at rest and masked on API")

        # 4. Create Real-Time Threat Alert -> Auto-Prioritization, Incident Creation & Push Notification Dispatch
        res = client.post(
            "/api/v1/alerts",
            headers=lead_headers,
            json={
                "title": "Critical Credential Stuffing Surge",
                "attack_category": "Brute Force",
                "source_ip": "203.0.113.55",
                "destination_ip": "10.0.0.12",
                "target_port": 22,
                "intended_target": "10.0.0.12 (Bastion SSH Server)",
                "reason_generated": "High-risk brute-force prediction triggered alert threshold.",
                "risk_score_100": 91.5,
                "action_taken": "Blocked",
            },
        )
        assert res.status_code == 201, f"Create alert failed: {res.text}"
        created_alert = res.json()
        assert created_alert["priority_tier"] == "CRITICAL"
        assert created_alert["notification_dispatched"] is True
        assert created_alert["incident_code"] is not None
        print(
            f"[PASS] 4. Real-Time Alert + Push Dispatch: Created {created_alert['alert_code']} "
            f"({created_alert['priority_label']}) & incident {created_alert['incident_code']}"
        )

        # 5. Notification Delivery Log (Email & Mobile Push)
        res = client.get("/api/v1/alerts/notifications", headers=analyst_headers)
        assert res.status_code == 200
        dispatches = res.json()
        channels_sent = {d["channel"] for d in dispatches if d["alert_code"] == created_alert["alert_code"]}
        assert "EMAIL" in channels_sent and "MOBILE_PUSH" in channels_sent
        print("[PASS] 5. Security Notifications: Verified both EMAIL and MOBILE_PUSH delivered for analyst preference")

        # 6. Strict RBAC: Security Analyst MUST be blocked (403) from Incident Management
        res = client.get("/api/v1/alerts/incidents", headers=analyst_headers)
        assert res.status_code == 403, f"Analyst should get 403 on incidents list, got {res.status_code}"

        res = client.patch(
            f"/api/v1/alerts/incidents/{created_alert['incident_id']}/status",
            headers=analyst_headers,
            json={"status": "IN_PROGRESS"},
        )
        assert res.status_code == 403

        res = client.post(
            f"/api/v1/alerts/incidents/{created_alert['incident_id']}/notes",
            headers=analyst_headers,
            json={"note_text": "Unauthorized analyst note attempt"},
        )
        assert res.status_code == 403
        print("[PASS] 6. RBAC Enforcement: Security Analyst strictly blocked (403) from Incident Management")

        # 7. Team Lead / Admin Incident Management: Open -> In Progress -> Completed + Add Notes
        res = client.get("/api/v1/alerts/incidents", headers=lead_headers)
        assert res.status_code == 200
        incidents = res.json()
        target_inc = next(i for i in incidents if i["id"] == created_alert["incident_id"])
        assert target_inc["status"] == "OPEN"
        assert target_inc["source_ip"] == "203.0.113.55"
        assert target_inc["intended_target"] == "10.0.0.12 (Bastion SSH Server)"

        res = client.patch(
            f"/api/v1/alerts/incidents/{target_inc['id']}/status",
            headers=lead_headers,
            json={"status": "IN_PROGRESS"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "IN_PROGRESS"

        res = client.post(
            f"/api/v1/alerts/incidents/{target_inc['id']}/notes",
            headers=lead_headers,
            json={"note_text": "Isolated SSH brute-force IP on edge ACL and rotated service keys."},
        )
        assert res.status_code == 201
        assert len(res.json()["notes"]) >= 1

        res = client.patch(
            f"/api/v1/alerts/incidents/{target_inc['id']}/status",
            headers=admin_headers,
            json={"status": "COMPLETED"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "COMPLETED"
        assert res.json()["completed_at"] is not None
        print("[PASS] 7. Incident Lifecycle: Verified Open -> In Progress -> Add Notes -> Completed")

        # 8. Auto-Sync from Prediction Save (without manual sync button)
        pa_res = client.get("/api/v1/prediction/probability-analysis", headers=analyst_headers)
        assert pa_res.status_code == 200
        ddos_flow = pa_res.json()["representative_flows"]["DDoS"]
        pred_res = client.post(
            "/api/v1/prediction/predict",
            headers=analyst_headers,
            json={
                "source_label": "203.0.113.250",
                "features": ddos_flow,
                "save_to_threats": True,
            },
        )
        assert pred_res.status_code == 200
        alerts_after = client.get("/api/v1/alerts?search=203.0.113.250", headers=analyst_headers).json()
        assert len(alerts_after) >= 1, "Saving a predicted threat must auto-generate a prioritized alert"
        print(f"[PASS] 8. Auto-Sync Prediction -> Alert: Verified {alerts_after[0]['alert_code']} auto-generated from ML prediction")

        # 9. Audit Log Verification
        res = client.get("/api/v1/audit?target_type=SECURITY_INCIDENT", headers=admin_headers)
        assert res.status_code == 200
        assert len(res.json()) > 0
        print(f"[PASS] 9. Audit Logging: Verified {len(res.json())} immutable incident management audit records")

        # 10. Real SMTP Delivery against local_smtp_inbox
        local_smtp_inbox.RECEIVED_EMAILS.clear()
        ready_port = {}

        def _run_smtp():
            async def _serve():
                srv = await asyncio.start_server(local_smtp_inbox.handle_smtp_client, "127.0.0.1", 0)
                ready_port["port"] = srv.sockets[0].getsockname()[1]
                async with srv:
                    await asyncio.sleep(3.0)

            asyncio.run(_serve())

        t = threading.Thread(target=_run_smtp, daemon=True)
        t.start()
        for _ in range(30):
            if "port" in ready_port:
                break
            time.sleep(0.05)

        orig_host, orig_port, orig_tls = settings.SMTP_HOST, settings.SMTP_PORT, settings.SMTP_USE_TLS
        try:
            settings.SMTP_HOST = "127.0.0.1"
            settings.SMTP_PORT = ready_port["port"]
            settings.SMTP_USE_TLS = False

            res = client.post(f"/api/v1/alerts/{created_alert['id']}/notify", headers=analyst_headers)
            assert res.status_code == 200, f"Manual notify failed: {res.text}"
            dispatched = res.json()
            email_item = next(d for d in dispatched if d["channel"] == "EMAIL")
            assert email_item["delivery_status"] == "SENT_SMTP"
            assert len(local_smtp_inbox.RECEIVED_EMAILS) == 1
            assert local_smtp_inbox.RECEIVED_EMAILS[0]["to"] == "alex.secure@netshield.ai"
            print("[PASS] 10. Real SMTP Delivery: Verified SENT_SMTP dispatch received in local_smtp_inbox")
        finally:
            settings.SMTP_HOST = orig_host
            settings.SMTP_PORT = orig_port
            settings.SMTP_USE_TLS = orig_tls

    print("=" * 60)
    print("ALL 10 MODULE 5 (ALERT MANAGEMENT) TESTS PASSED!")
    print("=" * 60)


if __name__ == "__main__":
    run_module5_tests()
