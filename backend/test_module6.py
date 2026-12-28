from fastapi.testclient import TestClient
from openpyxl import load_workbook
import io

from app.main import app
from app.db.init_db import init_db


def run_analytics_tests():
    print("Running Analytics Dashboard automated verification...")
    init_db()

    with TestClient(app) as client:
        # Authenticate Admin and Security Analyst
        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "admin",
            "password": "Admin@NetShield2026!",
        })
        assert res.status_code == 200, f"Admin login failed: {res.text}"
        admin_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "analyst_alex",
            "password": "Analyst@NetShield2026!",
        })
        assert res.status_code == 200, f"Analyst login failed: {res.text}"
        analyst_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        # 1. Analytics Overview
        res = client.get("/api/v1/analytics/overview", headers=analyst_headers)
        assert res.status_code == 200, f"Overview failed: {res.text}"
        ov = res.json()
        assert ov["traffic_status"] in {"NORMAL", "SPIKE_DETECTED", "ABNORMAL_ACTIVITY"}
        assert ov["total_intel_records"] >= 1
        assert 0.0 <= ov["overall_security_score"] <= 100.0
        assert ov["recurring_patterns_count"] >= 4
        print(
            f"[PASS] 1. Overview: status={ov['traffic_status']}, intel={ov['total_intel_records']}, "
            f"security_score={ov['overall_security_score']}/100"
        )

        # 2. Traffic Analytics & Automated Analysis Diagnostics
        res = client.get("/api/v1/analytics/traffic-analytics", headers=analyst_headers)
        assert res.status_code == 200, f"Traffic analytics failed: {res.text}"
        tr = res.json()
        assert tr["monitoring_route"] == "traffic"
        assert tr["overall_status"] in {"NORMAL", "SPIKE_DETECTED", "ABNORMAL_ACTIVITY"}
        assert len(tr["findings"]) >= 3
        assert len(tr["ai_narrative"]) > 20
        print(
            f"[PASS] 2. Traffic Analytics: {tr['status_label']}, packets={tr['total_packets']}, "
            f"spike_ratio={tr['spike_ratio']}x, findings={len(tr['findings'])}"
        )

        # 3. Consolidated Threat Intelligence Reports + Filters
        res = client.get("/api/v1/analytics/threat-reports", headers=analyst_headers)
        assert res.status_code == 200, f"Threat reports failed: {res.text}"
        rep = res.json()
        assert rep["total_records"] >= 5
        assert rep["predictions_count"] >= 1
        assert rep["alerts_count"] >= 1

        res_filtered = client.get(
            "/api/v1/analytics/threat-reports?source_type=PREDICTION",
            headers=analyst_headers,
        )
        assert res_filtered.status_code == 200
        assert all(r["source_type"] == "PREDICTION" for r in res_filtered.json()["records"])
        print(
            f"[PASS] 3. Threat Intelligence Reports: total={rep['total_records']} "
            f"(pred={rep['predictions_count']}, alerts={rep['alerts_count']}, inc={rep['incidents_count']})"
        )

        # 4. Downloadable PDF Report Export
        res_pdf = client.get("/api/v1/analytics/threat-reports/export?format=pdf", headers=analyst_headers)
        assert res_pdf.status_code == 200, f"PDF export failed: {res_pdf.text}"
        assert res_pdf.headers.get("content-type", "").startswith("application/pdf")
        assert res_pdf.content[:5] == b"%PDF-", "Invalid PDF magic header"
        assert len(res_pdf.content) > 1000
        print(f"[PASS] 4. PDF Export: valid PDF generated ({len(res_pdf.content)} bytes)")

        # 5. Downloadable Excel (.xlsx) Report Export
        res_xlsx = client.get("/api/v1/analytics/threat-reports/export?format=xlsx", headers=analyst_headers)
        assert res_xlsx.status_code == 200, f"Excel export failed: {res_xlsx.text}"
        assert "spreadsheetml.sheet" in res_xlsx.headers.get("content-type", "")
        assert res_xlsx.content[:2] == b"PK", "Invalid XLSX zip header"
        wb = load_workbook(io.BytesIO(res_xlsx.content))
        assert "Executive Summary" in wb.sheetnames
        assert "Threat Intelligence" in wb.sheetnames
        assert wb["Threat Intelligence"].max_row >= 2
        print(
            f"[PASS] 5. Excel Export: valid XLSX workbook ({len(res_xlsx.content)} bytes, "
            f"sheets={wb.sheetnames})"
        )

        # 6. Security Metrics (Visible to all roles, 0-100 scale, live DB & API checks)
        res_met = client.get("/api/v1/analytics/security-metrics", headers=analyst_headers)
        assert res_met.status_code == 200, f"Security metrics failed: {res_met.text}"
        met = res_met.json()
        assert 0.0 <= met["overall_security_score"] <= 100.0
        pillar_keys = {p["key"] for p in met["pillars"]}
        assert {
            "ml_model_accuracy",
            "intrusion_forecasting",
            "suspicious_activity_control",
            "database_health",
            "api_health",
        }.issubset(pillar_keys)
        for p in met["pillars"]:
            assert 0.0 <= p["score_100"] <= 100.0
        assert len(met["subsystems"]) >= 4
        print(
            f"[PASS] 6. Security Metrics (Analyst Role): overall={met['overall_security_score']}/100 "
            f"(grade {met['posture_grade']}), pillars={len(met['pillars'])}"
        )

        # 7. Attack Trend Monitoring & Recalculation
        res_tr = client.get("/api/v1/analytics/attack-trends", headers=analyst_headers)
        assert res_tr.status_code == 200, f"Attack trends failed: {res_tr.text}"
        trd = res_tr.json()
        assert len(trd["weekday_distribution"]) == 7
        assert len(trd["hourly_distribution"]) == 24
        assert len(trd["patterns"]) >= 4
        tuesday_match = any(
            p["day_of_week"] == "Tuesday" and "17:00" in p["time_window_utc"]
            for p in trd["patterns"]
        )
        assert tuesday_match, "Expected recurring Tuesday 17:00-20:00 attack pattern"

        res_ref = client.post("/api/v1/analytics/attack-trends/refresh", headers=admin_headers)
        assert res_ref.status_code == 200, f"Refresh attack trends failed: {res_ref.text}"
        print(
            f"[PASS] 7. Attack Trend Monitoring: peak={trd['peak_day']} ({trd['peak_time_window']}), "
            f"patterns={len(trd['patterns'])}"
        )

        # 8. Invalid Export Format Rejection
        res_bad = client.get("/api/v1/analytics/threat-reports/export?format=docx", headers=analyst_headers)
        assert res_bad.status_code == 400
        print("[PASS] 8. Invalid export format cleanly rejected with 400")

    print("All Analytics Dashboard checks passed (8/8).")


if __name__ == "__main__":
    run_analytics_tests()
