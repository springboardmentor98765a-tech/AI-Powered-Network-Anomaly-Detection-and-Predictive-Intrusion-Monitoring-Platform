# NetShield AI

Network Anomaly Detection & Predictive Intrusion Monitoring Platform.

---

## Work Progress Log

### 2026-12-25 — Module 7: AI Detection Module
- **Multi-Algorithm ML Model Training (`app/ml/train_ai_detection.py`)**: Benchmarks 5 supervised classifiers (**XGBoost**, **Random Forest**, **Decision Tree**, **KNN**, **Logistic Regression**) on the full stratified **CICIDS2017** dataset using a shared holdout split and **5-fold Stratified Cross-Validation**. Automatically selects and saves the top-performing model (`ai_detection_model.joblib`) with a downloadable endpoint (`GET /api/v1/ai-detection/model/download`).
- **Algorithm Performance Line Charts**: Multi-color line charts comparing all 5 algorithms across Accuracy, Precision, Recall, Weighted F1, Macro F1, and per-fold 5-Fold Cross-Validation accuracy.
- **Attack Classification**: Classifies flows as `SAFE` or `RISKY` and predicts exact attack types (`DDoS`, `DoS`, `Brute Force`, `PortScan`, `Web Attack`, `Botnet`, `Infiltration`) with confidence %, class probability breakdowns, and persisted history (`ai_classification_records`).
- **Behavioral Analysis**: Correlates live packet statistics (packet size, SYN/RST ratios, port spread, source spread) with `NetworkBehaviorMetric` and `SuspiciousActivity` Z-score baselines.
- **Prediction Workflows**: 7-stage end-to-end pipeline linking Data Ingestion, Preprocessing, Feature Extraction, Model Selection, Classification, Behavioral Analysis, and Risk Scoring/Alerting, with on-demand live capture workflow scans persisted in `ai_workflow_runs`.

### 2026-12-14 — Module 6: Analytics Dashboard Module
- **Traffic Analytics**: Reuses live captured packet telemetry (`PacketRecord`) linked directly to Network Monitoring, running automated statistical & behavioral diagnostics (`NORMAL`, `SPIKE_DETECTED`, `ABNORMAL_ACTIVITY`) with spike ratios, protocol concentration checks, and flagged IP overlap detection.
- **Threat Intelligence Reports**: Consolidates Predicted Threats, Real-Time Alerts, Security Incidents, and Anomaly Classifications into a unified filterable view with downloadable **PDF** (`reportlab`) and multi-sheet **Excel (.xlsx)** (`openpyxl`) exports (`GET /api/v1/analytics/threat-reports/export`).
- **Security Metrics**: Visible to all authenticated roles, scoring Threat Prediction ML accuracy (`99.67/100`), Intrusion Forecasting reliability, Suspicious Activity & Behavioral health, live PostgreSQL connectivity/latency, and API service readiness on a 0–100 scale.
- **Attack Trend Monitoring**: Tracks recurring weekday and hourly attack timeframes (such as Tuesday `17:00 - 20:00 UTC` credential surges and Friday `14:00 - 17:00 UTC` volumetric DDoS windows) alongside live telemetry timestamps and recommended window hardening controls.

### 2026-12-09 — Module 5: Alert Management Module
- **Real-Time Threat Alerts**: Generates prioritized threat alerts directly from Intrusion Prediction outputs (`POST /api/v1/alerts/generate-from-predictions`) or real-time triggers (`POST /api/v1/alerts`).
- **Alert Prioritization**: Categorizes alerts (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) directly from the 0–100 risk score computed in Intrusion Prediction, with direct UI navigation back to Intrusion Prediction.
- **Incident Management (Admin & Team Lead Only)**: Four-stage incident lifecycle (`OPEN`, `IN_PROGRESS`, `COMPLETED`, plus timestamped investigation notes) showing alert root cause, source/destination IP endpoints, and intended target asset, strictly protected via backend and frontend RBAC (`403 Forbidden` for Security Analysts).
- **Security Notifications**: Encrypted database storage (`user_notification_preferences`) for user email and mobile numbers with selectable channels (`EMAIL`, `MOBILE`, `BOTH`, `NONE`), optional real SMTP delivery (`SMTP_HOST` in `.env`, or offline local inbox via `backend/local_smtp_inbox.py`), browser desktop push notifications, and persistent delivery tracking (`notification_dispatches`).

### 2026-12-01 — Module 4: Intrusion Prediction Module
- **CICIDS2017 Dataset Preprocessing & ML Pipeline (`app/ml/preprocess_and_train.py`)**:
  - Streamed and cleaned **2,830,743 raw flow records** across all 8 CICIDS2017 CSVs (`data/raw/cicids2017/MachineLearningCSV.zip`), removing Inf/NaN/negative duration rows (`2,982` dropped) and extracting **51,083 stratified normalized training flows** across 24 core network flow features using `RobustScaler` + 99.9th percentile outlier clipping.
  - Trained and evaluated **XGBoost Classifier (99.71% accuracy)**, **Random Forest Classifier (99.50% accuracy)**, and a **Hybrid Ensemble (99.67% accuracy, 99.89% detection rate, 0.55% FPR)** persisted to `backend/app/ml/artifacts/`.
- **Threat Prediction**: Displays near-future predicted cyber threats with prominent early-warning notice banners, pop-up notice modal, triggering behavioral indicators, preventive recommendations, and live Module 2 packet telemetry ML scanning (`POST /api/v1/prediction/analyze-telemetry`).
- **Attack Probability Analysis**: Vector-level attack probabilities (`%` and `Low / Medium / High / Very High` tiers), CICIDS2017 attack port hotspots, feature importances, and an interactive **Live ML Flow Predictor** (`POST /api/v1/prediction/predict`).
- **Risk Scoring**: Transparent 0–100 and 0–10 risk scores with explicit formula breakdown (`0.45 × Attack_Probability + 0.25 × (Confidence × Severity) + 0.20 × Behavioral_Index + 0.10 × Asset_Exposure`) and automatic **High-Risk Security Warning** (≥ 80/100) advising password rotation, data point audits, and access point verification.
- **Intrusion Forecasting**: Historical-to-future intrusion volume timeline (`-6h` to `+6h`) and pattern recurrence analysis predicting whether observed patterns will repeat as cyber intrusions vs. non-repeating operational drift.

### 2026-11-24 — Module 3: Anomaly Detection Module
- **Network Behavior Analysis (Tabular Format with Technical Terms)**: Quantitative statistical profiling table tracking Packet Inter-Arrival Time (IAT), SYN:ACK handshake asymmetry, Shannon byte entropy, flow jitter, TCP out-of-order ratios, DNS NXDomain ratios, and TLS handshake latency against baseline means and standard deviations with Z-scores and technical diagnoses.
- **Suspicious Activity Detection & Analyst Escalation Workflow**:
  - Automatically identifies new unrecognized IP addresses and unauthorized user clearance breaches attempting to access restricted datasets.
  - **Analyst Workflow**: Security Analysts can inspect detected activities and escalate alerts directly to their Team Lead with a technical justification.
  - **Team Lead Resolution**: Strict RBAC prevents analysts from resolving; Team Leads and Administrators can take enforcement actions (`BLOCKED_IP`, `QUARANTINED_HOST`, `REVOKED_ACCESS`, `RATE_LIMITED`) or dismiss alerts (`DISMISSED_AUTHORIZED`, `DISMISSED_FALSE_POSITIVE`) with resolution audit notes.
- **Pattern Recognition**: Baselined catalog distinguishing regularly used IP addresses (verified gateways, identity providers, internal services) and regularly scheduled packet transfers (database syncs, backup replication, metric heartbeats).
- **Anomaly Classification**: Automated classification distinguishing active dangerous attacks (e.g., C2 beacons, brute force, DNS exfiltration) from operational mistakes/misconfigurations (e.g., NTP time drift, expired TLS certs, database backup overruns) with risk level ratings (Critical, High, Medium, Low), root cause analyses, and actionable remediation steps.

### 2026-11-18 — Module 2: Network Monitoring & Protocol Analysis
- **Packet Collection**: Ingests Wireshark `.pcap`/`.pcapng` packet captures with Scapy, plus on-demand high-fidelity synthetic packet generation.
- **Traffic Monitoring**: Calculates total packets collected, total traffic volume (bytes/KB/MB/GB), active IP connections, and traffic direction (Inbound, Outbound, Internal).
- **Protocol Analysis**: Classifies and visualizes TCP, UDP, HTTP, HTTPS, DNS, ICMP, ARP, and unclassified protocols with packet share, byte volume, and TCP:UDP ratio.
- **Top Talkers & Traffic Visualization**: Interactive time-series traffic charts, protocol distribution donut chart, top source/destination talkers, and searchable packet inspection table (filter by IP, protocol, port, and direction).

### 2026-11-13 — Module 1: Core Platform & Access Control
- **User Authentication & Self-Registration**: Self-service user registration with selectable platform roles, login via email/username, bcrypt password hashing, signed JWT with blocklist revocation on logout, and non-revealing 401 error messages.
- **Role-Based Access Control (RBAC)**: Strict permission enforcement on backend and frontend across 3 roles: Administrator, Team Lead / Supervisor, and Security Analyst.
- **Team Management**: Team creation, member assignment/removal, duplicate checks, and role-scoped team views.
- **Audit Logging**: Immutable security logs for logins, logouts, account updates, and team changes with search and filtering.
- **UI & Database**: Minimal light-theme UI using React (Vite, Tailwind CSS, shadcn/ui) with FastAPI and PostgreSQL.

---

## Quickstart

### Prerequisites
- Python 3.10+
- Node.js 18+
- PostgreSQL (database: `netshield`)

### 1. Backend
```bash
cd backend
python -m venv .venv
.\.venv\Scripts\activate      # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env        # Linux/macOS: cp .env.example .env
python run.py
```
- API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```
- Web UI: `http://localhost:5173`

*(Windows shortcut: run `.\start_backend.bat` and `.\start_frontend.bat` from root).*

### 3. Run Automated Tests
```bash
cd backend
python test_module1.py    # Module 1 (19 tests)
python test_module2.py    # Module 2 (10 tests)
python test_module3.py    # Module 3 (10 tests)
python test_module4.py    # Module 4 (9 tests)
python test_module5.py    # Module 5 (9 tests)
python test_module6.py    # Module 6 (8 tests)
python test_module7.py    # Module 7 (8 tests)
```

---

## Seed Evaluation Accounts

| Role | Username | Password |
| :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@NetShield2026!` |
| **Team Lead** | `lead_sarah` | `Lead@NetShield2026!` |
| **Security Analyst** | `analyst_alex` | `Analyst@NetShield2026!` |
