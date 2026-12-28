from fastapi.testclient import TestClient

from app.main import app
from app.db.init_db import init_db


def run_ai_detection_tests():
    print("Running AI Detection automated verification...")
    init_db()

    with TestClient(app) as client:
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

        # 1. Overview
        res = client.get("/api/v1/ai-detection/overview", headers=analyst_headers)
        assert res.status_code == 200, f"Overview failed: {res.text}"
        ov = res.json()
        assert ov["artifact_ready"] is True
        assert ov["algorithms_evaluated"] >= 5
        assert ov["selected_model_accuracy_pct"] >= 90.0
        print(
            f"[PASS] 1. Overview: model={ov['selected_model_name']} ({ov['selected_model_accuracy_pct']}%), "
            f"algs={ov['algorithms_evaluated']}, classifications={ov['total_classifications']}"
        )

        # 2. Multi-Algorithm Training Benchmark & Line Series
        res = client.get("/api/v1/ai-detection/training", headers=analyst_headers)
        assert res.status_code == 200, f"Training report failed: {res.text}"
        tr = res.json()
        assert len(tr["algorithms"]) == 5
        assert len(tr["metric_line_series"]) == 6
        assert len(tr["cv_fold_line_series"]) == 5
        winners = [a for a in tr["algorithms"] if a["is_selected"]]
        assert len(winners) == 1
        assert all(0.0 <= a["accuracy_pct"] <= 100.0 for a in tr["algorithms"])
        assert all(len(a["cv_folds_pct"]) == 5 for a in tr["algorithms"])
        print(
            f"[PASS] 2. Training Benchmark: winner={winners[0]['name']} "
            f"(acc={winners[0]['accuracy_pct']}%, cv={winners[0]['cv_mean_pct']}%)"
        )

        # 3. Model Download Endpoint
        res_dl = client.get("/api/v1/ai-detection/model/download", headers=analyst_headers)
        assert res_dl.status_code == 200, f"Model download failed: {res_dl.text}"
        assert len(res_dl.content) > 10000
        assert "attachment" in res_dl.headers.get("content-disposition", "").lower()
        print(f"[PASS] 3. Model Download: streamed {len(res_dl.content):,} bytes")

        # 4. Live Flow Classification using real CICIDS2017 representative vectors (DDoS + BENIGN)
        rep_flows = tr.get("representative_flows", {})
        assert "DDoS" in rep_flows and "BENIGN" in rep_flows, "Missing representative_flows in training report"

        res_atk = client.post(
            "/api/v1/ai-detection/classify",
            headers=analyst_headers,
            json={
                "source_ip": "198.51.100.91",
                "destination_port": int(rep_flows["DDoS"]["Destination Port"]),
                "features": rep_flows["DDoS"],
                "label_hint": "Automated DDoS vector verification",
            },
        )
        assert res_atk.status_code == 200, f"Classify attack failed: {res_atk.text}"
        atk = res_atk.json()
        assert atk["verdict"] == "RISKY", f"Expected RISKY for DDoS, got {atk}"
        assert atk["attack_type"] == "DDoS", f"Expected DDoS, got {atk['attack_type']}"
        assert len(atk["class_probabilities"]) >= 5
        assert len(atk["top_feature_signals"]) >= 4

        res_safe = client.post(
            "/api/v1/ai-detection/classify",
            headers=analyst_headers,
            json={
                "source_ip": "10.0.1.54",
                "destination_port": int(rep_flows["BENIGN"]["Destination Port"]),
                "features": rep_flows["BENIGN"],
                "label_hint": "Automated BENIGN vector verification",
            },
        )
        assert res_safe.status_code == 200, f"Classify benign failed: {res_safe.text}"
        safe = res_safe.json()
        assert safe["verdict"] == "SAFE", f"Expected SAFE for BENIGN, got {safe}"
        assert safe["attack_type"] == "BENIGN", f"Expected BENIGN, got {safe['attack_type']}"
        print(
            f"[PASS] 4. Live Classification: DDoS={atk['verdict']}/{atk['attack_type']} ({atk['confidence_pct']}%), "
            f"BENIGN={safe['verdict']}/{safe['attack_type']} ({safe['confidence_pct']}%)"
        )

        # 5. Classification History & Filtering
        res_hist = client.get("/api/v1/ai-detection/classifications?verdict=RISKY", headers=analyst_headers)
        assert res_hist.status_code == 200
        rows = res_hist.json()
        assert len(rows) >= 1
        assert all(r["verdict"] == "RISKY" for r in rows)
        print(f"[PASS] 5. Classification History: {len(rows)} risky records retrieved")

        # 6. Behavioral Analysis
        res_beh = client.get("/api/v1/ai-detection/behavioral-analysis", headers=analyst_headers)
        assert res_beh.status_code == 200, f"Behavioral analysis failed: {res_beh.text}"
        beh = res_beh.json()
        assert beh["overall_status"] in {"NORMAL", "DRIFT_DETECTED", "ANOMALOUS"}
        assert 0.0 <= beh["behavioral_health_score_100"] <= 100.0
        assert len(beh["feature_profiles"]) == 5
        print(
            f"[PASS] 6. Behavioral Analysis: status={beh['overall_status']}, "
            f"health={beh['behavioral_health_score_100']}/100, packets={beh['total_packets_inspected']}"
        )

        # 7. Prediction Workflows View
        res_wf = client.get("/api/v1/ai-detection/workflows", headers=analyst_headers)
        assert res_wf.status_code == 200, f"Workflows view failed: {res_wf.text}"
        wf = res_wf.json()
        assert len(wf["stages"]) == 7
        assert len(wf["recent_runs"]) >= 1
        print(
            f"[PASS] 7. Prediction Workflows: pipeline={wf['pipeline_status']}, "
            f"stages={len(wf['stages'])}, runs={len(wf['recent_runs'])}"
        )

        # 8. Execute End-to-End Live Workflow Scan
        res_run = client.post("/api/v1/ai-detection/workflows/run", headers=admin_headers)
        assert res_run.status_code == 200, f"Workflow execution failed: {res_run.text}"
        run = res_run.json()
        assert run["flows_analyzed"] >= 1
        assert run["attacks_detected"] + run["safe_flows"] == run["flows_analyzed"]
        print(
            f"[PASS] 8. Live Workflow Scan: {run['run_code']} analyzed {run['flows_analyzed']} hosts "
            f"({run['attacks_detected']} risky, {run['safe_flows']} safe) in {run['duration_ms']} ms"
        )

    print("All AI Detection checks passed (8/8).")


if __name__ == "__main__":
    run_ai_detection_tests()
