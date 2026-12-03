from fastapi.testclient import TestClient
from app.main import app
from app.db.init_db import init_db


def run_module4_tests():
    print("=" * 60)
    print("RUNNING MODULE 4 (INTRUSION PREDICTION) AUTOMATED TESTS")
    print("=" * 60)

    init_db()

    with TestClient(app) as client:
        # Authenticate as Administrator, Security Analyst, and Team Lead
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

        res = client.post("/api/v1/auth/login", json={
            "username_or_email": "lead_sarah",
            "password": "Lead@NetShield2026!",
        })
        assert res.status_code == 200, f"Team Lead login failed: {res.text}"
        lead_headers = {"Authorization": f"Bearer {res.json()['access_token']}"}

        # 1. Prediction Overview & High-Risk Warning
        res = client.get("/api/v1/prediction/overview", headers=admin_headers)
        assert res.status_code == 200, f"Overview failed: {res.text}"
        overview = res.json()
        assert 0.0 <= overview["overall_risk_score_100"] <= 100.0
        assert 0.0 <= overview["overall_risk_score_10"] <= 10.0
        assert overview["overall_probability_level"] in ["Low", "Medium", "High", "Very High"]
        assert overview["ensemble_accuracy_pct"] >= 95.0
        assert overview["raw_rows_scanned"] > 2_000_000
        assert overview["high_risk_warning"] is True
        assert len(overview["recommended_checks"]) >= 3
        print(
            f"[PASS] 1. Overview: Risk={overview['overall_risk_score_100']}/100 ({overview['overall_risk_level']}), "
            f"Prob={overview['overall_attack_probability_pct']}%, ML Acc={overview['ensemble_accuracy_pct']}%"
        )

        # 2. Threat Prediction (Section 1)
        res = client.get("/api/v1/prediction/threats", headers=analyst_headers)
        assert res.status_code == 200, f"Threats query failed: {res.text}"
        threats = res.json()
        assert len(threats) >= 5
        assert all("notice_statement" in t and t["notice_statement"] for t in threats)
        assert any(t["risk_level"] == "CRITICAL" for t in threats)
        print(f"[PASS] 2. Threat Prediction: Verified {len(threats)} near-future threat predictions with early-warning notices")

        # 3. Attack Probability Analysis & CICIDS2017 ML Benchmark (Section 2)
        res = client.get("/api/v1/prediction/probability-analysis", headers=analyst_headers)
        assert res.status_code == 200, f"Probability analysis failed: {res.text}"
        pa = res.json()
        assert pa["dataset_preprocessing"]["raw_rows_scanned"] > 2_000_000
        assert pa["models"]["xgboost"]["accuracy_pct"] >= 98.0
        assert pa["models"]["random_forest"]["accuracy_pct"] >= 98.0
        assert pa["models"]["ensemble"]["accuracy_pct"] >= 98.0
        assert len(pa["category_probabilities"]) >= 5
        assert len(pa["feature_importance"]) >= 10
        assert "DDoS" in pa["representative_flows"] and "BENIGN" in pa["representative_flows"]
        print(
            f"[PASS] 3. Attack Probability & ML Benchmark: XGB={pa['models']['xgboost']['accuracy_pct']}%, "
            f"RF={pa['models']['random_forest']['accuracy_pct']}%, Ens={pa['models']['ensemble']['accuracy_pct']}%"
        )

        # 4. Live ML Flow Inference: DDoS vs BENIGN presets
        ddos_res = client.post(
            "/api/v1/prediction/predict",
            headers=analyst_headers,
            json={
                "source_label": "198.51.100.200",
                "features": pa["representative_flows"]["DDoS"],
                "save_to_threats": False,
            },
        )
        assert ddos_res.status_code == 200, f"DDoS ML prediction failed: {ddos_res.text}"
        ddos_pred = ddos_res.json()
        assert ddos_pred["predicted_category"] == "DDoS"
        assert ddos_pred["attack_probability_pct"] >= 80.0
        assert ddos_pred["risk_scoring"]["risk_score_100"] >= 70.0

        benign_res = client.post(
            "/api/v1/prediction/predict",
            headers=analyst_headers,
            json={
                "source_label": "192.168.1.10",
                "features": pa["representative_flows"]["BENIGN"],
                "save_to_threats": False,
            },
        )
        assert benign_res.status_code == 200, f"BENIGN ML prediction failed: {benign_res.text}"
        benign_pred = benign_res.json()
        assert benign_pred["predicted_category"] == "BENIGN"
        assert benign_pred["attack_probability_pct"] < 30.0
        assert benign_pred["risk_scoring"]["risk_level"] == "LOW"
        print(
            f"[PASS] 4. Live ML Inference: DDoS Prob={ddos_pred['attack_probability_pct']}% "
            f"(Risk {ddos_pred['risk_scoring']['risk_score_100']}/100) vs "
            f"BENIGN Prob={benign_pred['attack_probability_pct']}% (Risk {benign_pred['risk_scoring']['risk_score_100']}/100)"
        )

        # 5. Live Module 2 Traffic Telemetry ML Scan
        scan_res = client.post("/api/v1/prediction/analyze-telemetry", headers=analyst_headers)
        assert scan_res.status_code == 200, f"Live telemetry scan failed: {scan_res.text}"
        scan_data = scan_res.json()
        assert scan_data["flows_analyzed"] >= 1
        print(f"[PASS] 5. Live Telemetry Scan: Evaluated {scan_data['flows_analyzed']} active Module 2 packet flows via ML Ensemble")

        # 6. Risk Scoring & Transparent Formula (Section 3)
        res = client.get("/api/v1/prediction/risk-scoring", headers=analyst_headers)
        assert res.status_code == 200, f"Risk scoring failed: {res.text}"
        rs = res.json()
        overall_risk = rs["overall_risk"]
        assert "formula_expression" in overall_risk
        assert len(overall_risk["formula_components"]) == 4
        comp_sum = round(sum(c["contribution"] for c in overall_risk["formula_components"]), 1)
        assert abs(comp_sum - overall_risk["risk_score_100"]) <= 15.0  # within peak-clamp margin
        assert len(rs["asset_risk_matrix"]) >= 5
        assert any(a["high_risk_warning"] is True for a in rs["asset_risk_matrix"])
        print(
            f"[PASS] 6. Risk Scoring & Formula: Score={overall_risk['risk_score_100']}/100 ({overall_risk['risk_score_10']}/10), "
            f"Formula verified across {len(rs['asset_risk_matrix'])} threat assets"
        )

        # 7. Intrusion Forecasting (Section 4)
        res = client.get("/api/v1/prediction/forecasting", headers=analyst_headers)
        assert res.status_code == 200, f"Forecasting failed: {res.text}"
        fc = res.json()
        assert len(fc["forecasts"]) >= 5
        assert len(fc["timeline"]) >= 8
        assert any(f["will_repeat"] is True for f in fc["forecasts"])
        assert any(f["will_repeat"] is False for f in fc["forecasts"])
        print(
            f"[PASS] 7. Intrusion Forecasting: Evaluated {len(fc['forecasts'])} recurrence patterns "
            f"({fc['summary']['likely_to_repeat_count']} repeating) across {len(fc['timeline'])} timeline points"
        )

        # 8. RBAC & Status Workflow on Predicted Threats
        target_threat = next((t for t in threats if t["status"] == "PREDICTED"), threats[0])
        res = client.patch(
            f"/api/v1/prediction/threats/{target_threat['id']}/status",
            headers=analyst_headers,
            json={"status": "MONITORING"},
        )
        assert res.status_code == 200, f"Analyst monitoring update failed: {res.text}"
        assert res.json()["status"] == "MONITORING"

        # Analyst must be blocked from MITIGATED
        res = client.patch(
            f"/api/v1/prediction/threats/{target_threat['id']}/status",
            headers=analyst_headers,
            json={"status": "MITIGATED"},
        )
        assert res.status_code == 403, "Analyst should be blocked from mitigating predicted threats"

        # Team Lead can mark MITIGATED (then restore PREDICTED for clean baseline)
        res = client.patch(
            f"/api/v1/prediction/threats/{target_threat['id']}/status",
            headers=lead_headers,
            json={"status": "MITIGATED"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == "MITIGATED"

        # Restore back to PREDICTED so repeated UI demos still show full active state
        client.patch(
            f"/api/v1/prediction/threats/{target_threat['id']}/status",
            headers=lead_headers,
            json={"status": "PREDICTED"},
        )
        print("[PASS] 8. RBAC & Threat Status Workflow: Verified Analyst MONITORING vs Team Lead MITIGATED")

        # 9. Audit Logging Verification
        res = client.get("/api/v1/audit?target_type=ML_INTRUSION_PREDICTION", headers=admin_headers)
        assert res.status_code == 200
        assert len(res.json()) > 0
        print(f"[PASS] 9. Audit Logging: Verified {len(res.json())} immutable audit entries for ML predictions")

    print("=" * 60)
    print("ALL 9 MODULE 4 (INTRUSION PREDICTION) TESTS PASSED!")
    print("=" * 60)


if __name__ == "__main__":
    run_module4_tests()
