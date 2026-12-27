# NetShield AI — Architecture & Module Documentation (Milestones 1–3)

## 1. Implemented Scope (All 7 Application Modules)

1. **Module 1 — User Management & RBAC**:
   - User registration (`/api/auth/register`), login/logout (`/api/auth/login`, `/api/auth/logout`), JWT authentication (`HS256`), Argon2 password hashing (`pwdlib`), protected Next.js routes, RBAC (`Administrator`, `Security Analyst`, `Team Lead`, `VIEWER`), own profile & password management, team management, and security audit logging.
2. **Module 2 — Network Monitoring & Wireshark/TShark Integration**:
   - OS & TShark interface discovery (`/api/network/interfaces`), bounded TShark packet metadata capture, `.pcap`/`.pcapng` upload analyzer (`/api/network/pcap/analyze` with TShark + pure-Python libpcap fallback), bidirectional 5-tuple flow aggregation (zero payload storage), WebSocket live broadcasts (`/ws/monitoring`), and clear separation between **Dataset Demonstration Mode (`DEMO`, CICIDS2017)** and **Live Monitoring Mode (`LIVE`, TShark/PCAP)**.
3. **Module 3 — AI Anomaly Detection Engine**:
   - Unsupervised **Isolation Forest** trained exclusively on `BENIGN` CICIDS2017 baseline flows (`isolation_forest_live.joblib` for 28 TShark-extractable features + `isolation_forest_full.joblib` for 78 CICIDS2017 features), combined with behavioral heuristics (abnormal packet frequency, traffic spikes, SYN flood / RST bursts, asymmetric probing, sensitive port targeting) to classify `NORMAL`, `SUSPICIOUS`, and `ANOMALOUS` flows.
4. **Module 4 — Intrusion Prediction & Risk Scoring**:
   - Supervised binary & multiclass XGBoost / Scikit-learn prediction pipeline (`ml_engine/prediction/intrusion_predictor.py`) exposed via `/api/detection/predict` and `/api/detection/predictions`, producing attack category, model confidence, transparent risk score (`0–100`), severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and indicator-level explanations.
5. **Module 5 — Alert & Incident Management**:
   - Automated `SecurityAlert` creation on flagged intrusions/anomalies, search & filter (`/api/alerts` by severity, attack category, status, date), WebSocket critical alert notifications, status workflow (`NEW`, `INVESTIGATING`, `RESOLVED`, `FALSE POSITIVE`), and incident escalation/history tracking (`/api/incidents`).
6. **Module 6 — Cybersecurity Analytics & Report Generation**:
   - Live database-backed analytics endpoints (`/api/analytics/overview`, `/traffic`, `/attacks`, `/protocols`) powering 8 interactive Recharts visualizations plus downloadable JSON, CSV, and PDF security intelligence reports (`/api/reports`, `/api/reports/generate`).
7. **Module 7 — AI Detection & Model Management**:
   - Real CICIDS2017 evaluation metrics across 7 algorithms (Isolation Forest, Decision Tree, Random Forest, Logistic Regression, Calibrated LinearSVC, KNN, XGBoost Binary & Multiclass), confusion matrices, Random Forest feature importance, prediction history, and Admin-gated model retraining (`/api/models/metrics`, `/api/models/train`).

---

## 2. System Data Flow

```
Local Wireshark/TShark Sensor  ──┐
  (or CICIDS2017 Demo Replay)  ──┼──► FastAPI Backend (/api/network/flows)
                                 │        │
                                 │        ├──► Anomaly Detector (Isolation Forest + Behavioral Rules)
                                 │        ├──► Intrusion Predictor (XGBoost Binary & Multiclass)
                                 │        └──► SecurityAlert Auto-Creation & WebSocket Push
                                 │        │
                                 │        ▼
                                 │   PostgreSQL / SQLAlchemy ORM (Alembic Migrations)
                                 │        │
                                 └────────┴──► Next.js + Tailwind SOC Dashboard (REST + WebSocket)
```

---

## 3. Database Schema (`backend/app/models/` + `backend/migrations/`)

1. `users`
2. `roles` & `user_roles`
3. `teams` & `team_members`
4. `network_interfaces`
5. `network_flows`
6. `packet_statistics`
7. `anomaly_detections`
8. `intrusion_predictions`
9. `security_alerts`
10. `incidents`
11. `ml_models`
12. `model_metrics`
13. `prediction_history`
14. `audit_logs` (plus `auth_sessions`)
