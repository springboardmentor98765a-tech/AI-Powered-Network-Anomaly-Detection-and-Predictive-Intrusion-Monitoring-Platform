# NetShield AI

**AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform**

NetShield AI is a full-stack cybersecurity platform that combines live packet capture, machine-learning-based intrusion prediction, multi-algorithm AI detection, rule-based anomaly classification, automated alert management, and security analytics into a single authenticated workspace. It is built for security analysts, SOC teams, and administrators who need a unified view of network activity, threat intelligence, and incident response.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Technology Stack](#technology-stack)
3. [Module Overview](#module-overview)
4. [Module 1 — User Management](#module-1--user-management)
5. [Module 2 — Network Monitoring](#module-2--network-monitoring)
6. [Module 3 — Anomaly Detection](#module-3--anomaly-detection)
7. [Module 4 — Intrusion Prediction](#module-4--intrusion-prediction)
8. [Module 5 — Alert Management](#module-5--alert-management)
9. [Module 6 — Analytics Dashboard](#module-6--analytics-dashboard)
10. [Module 7 — AI Detection](#module-7--ai-detection)
11. [Database Schema](#database-schema)
12. [API Reference](#api-reference)
13. [ML Datasets and Artifacts](#ml-datasets-and-artifacts)
14. [Local Setup](#local-setup)
15. [Environment Variables](#environment-variables)
16. [Repository Structure](#repository-structure)
17. [Validation Checklist](#validation-checklist)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        USERS / CLIENTS                                  │
│           Security Analyst · Team Lead · Administrator                  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │  HTTPS  (port 5173 dev / 443 prod)
┌───────────────────────────────▼─────────────────────────────────────────┐
│                     REACT FRONTEND  (Vite + React 19)                   │
│                                                                         │
│  /dashboard          /network-monitoring     /anomaly-detection          │
│  /intrusion-prediction  /alert-management    /analytics-dashboard        │
│  /ai-detection       /users  /roles  /teams  /audit-logs                 │
│                                                                         │
│  AuthContext · ProtectedRoute · RoleGuard · Axios API client            │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │  REST / JSON  (port 8000)
┌───────────────────────────────▼─────────────────────────────────────────┐
│                   FASTAPI BACKEND  (Python 3.12)                        │
│                                                                         │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                        API GATEWAY LAYER                         │   │
│  │  JWT Auth · Role Guards · Rate Limiting · CORS · Audit Logging   │   │
│  └──┬────────┬────────┬────────┬────────┬────────┬────────┬─────────┘   │
│     │        │        │        │        │        │        │             │
│  ┌──▼──┐  ┌──▼──┐  ┌──▼──┐  ┌──▼──┐  ┌──▼──┐  ┌──▼──┐  ┌──▼──┐       │
│  │ M1  │  │ M2  │  │ M3  │  │ M4  │  │ M5  │  │ M6  │  │ M7  │       │
│  │Auth │  │Net  │  │Anom │  │Intr │  │Alert│  │Dash │  │ AI  │       │
│  │RBAC │  │Cap  │  │Det  │  │Pred │  │Mgmt │  │brd  │  │Det  │       │
│  └──┬──┘  └──┬──┘  └──┬──┘  └──┬──┘  └──┬──┘  └──┬──┘  └──┬──┘       │
│     │        │        │        │        │        │        │             │
│  ┌──▼────────▼────────▼────────▼────────▼────────▼────────▼─────────┐  │
│  │                      SERVICE LAYER                                │  │
│  │  network_capture · anomaly_detection · intrusion_prediction       │  │
│  │  alert_management · analytics_dashboard · analytics_export        │  │
│  │  ai_detection                                                     │  │
│  └──────────────────────────┬────────────────────────────────────────┘  │
│                             │                                           │
│  ┌──────────────────────────▼────────────────────────────────────────┐  │
│  │               BACKGROUND WORKER THREAD                            │  │
│  │  alert_management.worker_loop() — scans predictions every 30s     │  │
│  │  Deduplicates flows · Persists SecurityAlert rows · Sends email   │  │
│  └───────────────────────────────────────────────────────────────────┘  │
└───────────────────────┬─────────────────────┬───────────────────────────┘
                        │                     │
        ┌───────────────▼──────┐   ┌──────────▼──────────────────┐
        │   PostgreSQL DB      │   │   ML Artifacts (local disk)  │
        │                      │   │                              │
        │  users               │   │  ml/artifacts/               │
        │  roles               │   │  ├─ module4_intrusion_       │
        │  user_roles          │   │     model.joblib             │
        │  teams               │   │  └─ module7_ai_detection_    │
        │  team_members        │   │     model.h5                 │
        │  audit_logs          │   │                              │
        │  auth_sessions       │   │  ml/data/raw/                │
        │  network_capture_    │   │  ├─ extracted/cic.csv        │
        │    sessions          │   │  ├─ cic_ddos.csv             │
        │  network_packets     │   │  └─ UNSW_NB15_training-      │
        │  suspicious_activity │   │     set.csv                  │
        │    _reports          │   └──────────────────────────────┘
        │  protected_data_     │
        │    resources         │            ┌──────────────────────┐
        │  security_alerts     │            │  TShark / Wireshark  │
        │  alert_incident_     │            │  (packet capture)    │
        │    notes             │◄───────────│                      │
        │  alert_notifications │            │  psutil              │
        └──────────────────────┘            │  (host telemetry)    │
                                            └──────────────────────┘
```

### Data flow — threat detection pipeline

```
Network Interface
      │
      ▼ (TShark subprocess)
NetworkCaptureManager
      │  batch insert
      ▼
network_packets table
      │
      ├──► Module 3: Anomaly Detection
      │       flow grouping · baseline comparison · risk scoring
      │
      ├──► Module 4: Intrusion Prediction
      │       _live_feature_rows() → Random Forest → risk_score 0–100
      │                │
      │                ▼
      │       Module 5: Alert Worker (every 30s)
      │               dedup by fingerprint → SecurityAlert rows
      │               → email/SMS for HIGH priority
      │
      └──► Module 7: AI Detection
              reuses Module 4 flow extraction
              → 6-algorithm benchmark model (h5)
              → multiclass attack classification
              → behavioral profiling per source IP
```

---

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React 19, Vite 8, JavaScript (ES2022), CSS |
| Routing | React Router DOM v7 |
| HTTP client | Axios |
| Icons | Lucide React |
| Backend | Python 3.12, FastAPI |
| ORM | SQLAlchemy 2 (mapped classes) |
| Migrations | Alembic |
| Database | PostgreSQL |
| Authentication | JWT (HS256 via PyJWT) + Argon2 password hashing (pwdlib) |
| Packet capture | Wireshark / TShark |
| Host telemetry | psutil |
| ML — training | scikit-learn (Random Forest, Decision Tree, HGB, KNN, MLP, LR) |
| ML — data | pandas, NumPy |
| ML — artifact | joblib (Module 4), h5py HDF5 (Module 7) |
| Settings | pydantic-settings |
| Background tasks | Python threading (alert worker) |
| Notifications | SMTP email, Twilio SMS |
| Version control | Git + GitHub |

---

## Module Overview

| # | Module | Route | Access |
|---|---|---|---|
| 1 | User Management | `/users` `/roles` `/teams` `/audit-logs` | Administrator (users/roles/audit); all roles (teams) |
| 2 | Network Monitoring | `/network-monitoring` | Administrator, Security Analyst, Team Lead |
| 3 | Anomaly Detection | `/anomaly-detection` | Administrator, Security Analyst, Team Lead |
| 4 | Intrusion Prediction | `/intrusion-prediction` | Administrator, Security Analyst, Team Lead |
| 5 | Alert Management | `/alert-management` | Administrator, Security Analyst, Team Lead |
| 6 | Analytics Dashboard | `/analytics-dashboard` | Administrator, Security Analyst, Team Lead |
| 7 | AI Detection | `/ai-detection` | Administrator, Security Analyst, Team Lead |
| — | Security Overview | `/dashboard` | All authenticated users |

---

## Module 1 — User Management

Provides the authentication and authorisation foundation for the entire platform. No other module can be reached without passing Module 1's checks.

### Authentication

- Login by email or username with Argon2-hashed password verification.
- On success, a **JWT access token** (HS256) is issued with a unique JTI tied to an `auth_sessions` record.
- Every API request carries the token in `Authorization: Bearer <token>`.
- Logout revokes the JTI immediately — the token is rejected before its natural expiry.
- Password changes revoke **all** active sessions for the account.
- Inactive accounts are rejected at login and at every API call.

### Role-based access control (RBAC)

Three roles are pre-seeded at setup:

| Role | Capabilities |
|---|---|
| **Administrator** | Full access — user/role/team management, audit logs, ML model training |
| **Security Analyst** | Read access to all security modules; can submit suspicious-activity reports |
| **Team Lead / Supervisor** | Same as Analyst plus can review and act on suspicious-activity reports |

Enforcement is dual-layer:
- **Backend** — `require_roles(*roles)` FastAPI dependency on every protected endpoint. Denials generate `ACCESS_DENIED` audit events.
- **Frontend** — `RoleGuard` and `ProtectedRoute` components in `App.jsx`.

### Team management

- Teams represent operational units (e.g. SOC shifts).
- Each team has an optional Team Lead.
- Analysts submit suspicious-activity reports to a team; only that team's lead or an Administrator can review them.

### Audit logging

Every security-relevant event is recorded:

| Event | Trigger |
|---|---|
| `USER_LOGIN` / `USER_LOGIN_FAILED` / `USER_LOGOUT` | Auth endpoints |
| `USER_CREATED` / `USER_UPDATED` / `USER_DEACTIVATED` | User management |
| `PASSWORD_CHANGED` | Change-password endpoint |
| `ROLE_ASSIGNED` / `ROLE_REVOKED` | Role management |
| `TEAM_CREATED` / `TEAM_MEMBER_ADDED` | Team management |
| `ACCESS_DENIED` | `require_roles` dependency rejection |
| `DATA_CLEARANCE_DENIED` | Anomaly module clearance simulation |
| `AI_DETECTION_MODEL_TRAINED` | Module 7 training |
| `INTRUSION_PREDICTION_MODEL_TRAINED` | Module 4 training |
| `SUSPICIOUS_ACTIVITY_REPORT_SUBMITTED` / `_REVIEWED` | Module 3 workflow |

### Key files

```
backend/app/core/security.py          JWT + Argon2 utilities
backend/app/api/auth.py               /auth/login, /me, /logout, /change-password
backend/app/api/deps.py               require_roles dependency
backend/app/api/users.py              CRUD user management
backend/app/api/roles.py              Role management
backend/app/api/teams.py              Team + membership management
backend/app/api/audit.py              Audit log listing
backend/app/db/seed_roles.py          Seed the 3 roles
backend/app/db/seed_admin.py          Interactive first-admin creation
frontend/src/context/AuthContext.jsx  Token storage + decoded user
frontend/src/components/ProtectedRoute.jsx  Route-level RBAC guards
```

---

## Module 2 — Network Monitoring

The data collection backbone. Captures live packet metadata via TShark, persists it in PostgreSQL, and provides traffic analysis. All downstream ML and detection modules depend on the data produced here.

### Packet collection

- Uses **TShark** (Wireshark CLI) as a subprocess outputting tab-separated fields.
- Discovers available network interfaces automatically; falls back to the standard Wireshark Windows installation path.
- Captures per-packet: timestamp, source/destination IPv4/IPv6, protocol label, TCP/UDP ports, frame length, and protocol stack string.
- Writes packets in batches — not per-packet — to avoid write amplification.
- One active capture session at a time, tracked in `network_capture_sessions`.

### Traffic monitoring

- Configurable analysis window: **15 / 30 / 60 / 120 minutes**.
- Packet and byte totals; unique source and destination IP counts.
- Incoming / outgoing / unknown direction estimates using local interface addresses from `psutil`.
- Top source IPs, destination IPs, and endpoint pairs by packet count.
- Minute-granularity traffic timeline.
- Packet-level filtering by IP, protocol, port, and time range.

### Protocol classification

Classified from TShark's `frame.protocols` field:

`HTTP` · `HTTPS/TLS` · `DNS` · `ICMP/ICMPv6` · `ARP` · `TCP` · `UDP` · `Other`

### Key files

```
backend/app/services/network_capture.py   NetworkCaptureManager class
backend/app/api/network.py                Capture control + monitoring endpoints
backend/app/network_models.py             NetworkCaptureSession, NetworkPacket tables
frontend/src/pages/NetworkMonitoringPage.jsx
```

---

## Module 3 — Anomaly Detection

Analyses captured packet history and application audit events to surface suspicious behaviour with explainable risk scores. Rule-based — not a trained ML classifier.

### Network behaviour analysis

- Groups packets into flows by 5-tuple: `(src_ip, dst_ip, protocol, src_port, dst_port)`.
- Reports: packet count, total bytes, avg packet size, packets/second, first/last seen.
- Protocol composition and high-volume source breakdown.

### Suspicious activity detection

Two sources:
1. **New IP addresses** — first-seen IPs in the current window (review signal, not proof of malice).
2. **Authorization denials** — `ACCESS_DENIED` and `DATA_CLEARANCE_DENIED` audit events, with actor, endpoint, required role/clearance, and attempt count.

**Suspicious-activity report workflow:**
- Analyst submits a report linking a flag to a team → `PENDING`.
- Team Lead or Administrator reviews → `ACTION_TAKEN` or `DISMISSED` with a note.
- Outcome recorded in audit log.

### Pattern recognition

30-day lookback identifies:
- Recurring IPs (active across multiple sessions or days).
- Recurring flows (same 5-tuple appearing in ≥2 sessions).
- Separated into *provisional* (single session) vs *recurring*.

### Anomaly classification

Each finding gets a **risk score 0–100**, severity band, label, description, and evidence dict.

| Severity | Score |
|---|---|
| Informational | 0–14 |
| Low | 15–39 |
| Medium | 40–64 |
| High | 65–84 |
| Critical | 85–100 |

Traffic rate comparison uses a **7-day historical baseline**. Rate spikes are computed as standard-deviation deviations from that mean.

### Key files

```
backend/app/services/anomaly_detection.py   build_anomaly_analysis()
backend/app/api/anomaly.py                  Analysis, reports, clearance endpoints
backend/app/anomaly_models.py               SuspiciousActivityReport, ProtectedDataResource
frontend/src/pages/AnomalyDetectionPage.jsx
```

---

## Module 4 — Intrusion Prediction

Supervised binary classifier (Benign vs Attack) trained on the CIC-IDS-2018 dataset, applied to live flow features extracted from captured packets.

### How it works

1. **Dataset preprocessing** — reads `ml/data/raw/extracted/cic.csv` in 50,000-row chunks, converts 11 flow features to numeric, fills missing values with training medians, maps all non-empty attack labels to `Attack`.
2. **Training** — stratified 75/25 split → Random Forest (`n_estimators=140, max_depth=20, class_weight=balanced_subsample`).
3. **Evaluation** — accuracy, attack precision/recall/F1, false-positive rate, confusion matrix on the 25% holdout.
4. **Artifact** — saved to `ml/artifacts/module4_intrusion_model.joblib` (joblib compressed).
5. **Live scoring** — `_live_feature_rows(db, window_minutes)` groups captured packets into flows and extracts the 11 features; the saved model scores each flow.

### 11 shared flow features

```
Dst Port · Protocol · Flow Duration · Tot Fwd Pkts · Tot Bwd Pkts
TotLen Fwd Pkts · TotLen Bwd Pkts · Flow Pkts/s · Flow Byts/s
Pkt Len Mean · Pkt Len Std
```

These same 11 features are used by Module 7.

### Risk and recurrence formulas

```
risk_score        = round(attack_probability × 100)
repeat_probability = repeat_active_days ÷ observed_network_days × 100
                     (withheld until ≥3 observed network days)
```

Risk bands: **Low** 0–39 · **Medium** 40–69 · **High** 70–94 · **Critical Review** 95–100.

A score ≥ 95 displays a recommendation to check affected account passwords and access point configuration. This is a review cue only — no automated action is taken.

### Dataset stats (local extract)

- File: `ml/data/raw/extracted/cic.csv` — 358 MB, 1,048,575 rows
- Labels: Benign (667,626) · FTP-BruteForce (193,360) · SSH-Bruteforce (187,589)
- All traffic dated 14 February 2018

### Key files

```
backend/app/services/intrusion_prediction.py   Training, scoring, flow extraction
backend/app/api/intrusion_prediction.py        Dataset status, train, analysis endpoints
ml/artifacts/module4_intrusion_model.joblib    Saved model (gitignored)
frontend/src/pages/IntrusionPredictionPage.jsx
```

---

## Module 5 — Alert Management

Converts Module 4's continuous flow predictions into persistent, deduplicated incidents. Runs a background worker that polls predictions every 30 seconds without any manual trigger.

### Alert generation

1. `worker_loop` (started in `app/main.py` lifespan) calls `scan_predictions()` every 30 s.
2. Flows with `risk_score >= 1` are fingerprinted: `SHA-256(sorted endpoint pair + protocol)`.
3. **New fingerprint** → insert `SecurityAlert` row.
4. **Existing fingerprint** → update `occurrence_count`, `last_seen`, risk score; reopen if `COMPLETED`; queue new notification generation if priority escalated.

### Priority bands

| Priority | Score | Notifications |
|---|---|---|
| LOW | 1–39 | App only |
| MEDIUM | 40–69 | App only |
| HIGH | 70–100 | Email + SMS to opted-in users |

### Incident lifecycle

```
OPEN  →  IN_PROGRESS  →  COMPLETED
                               ↓ (recurrence)
                             OPEN  (automatically reopened)
```

Analysts and Team Leads can add timestamped investigation notes and move incidents through the lifecycle.

### Notifications

- **Email (SMTP)** — all HIGH alerts in one scan cycle are grouped into a single digest per opted-in user.
- **SMS (Twilio)** — one SMS per new HIGH alert.
- Delivery state tracked in `alert_notifications` (PENDING → SENT / FAILED, up to 5 retries).
- Demo email: `POST /alerts/demo-email` creates one synthetic HIGH incident and sends a one-time email to the signed-in administrator.

### Key files

```
backend/app/services/alert_management.py   worker_loop, scan_predictions, notifications
backend/app/api/alerts.py                  CRUD + status + notes + demo email
backend/app/models.py                      SecurityAlert, AlertIncidentNote, AlertNotification
frontend/src/pages/AlertManagementPage.jsx
```

---

## Module 6 — Analytics Dashboard

Aggregates data from all modules into four analytical tabs and generates a combined XLSX threat intelligence report. Does not collect new data.

### Tab 1 — Traffic Analytics

Compares recent packet rates against a 7-day baseline:

| State | Threshold |
|---|---|
| `NORMAL` | Within baseline variation |
| `ABNORMAL` | ≥ `max(mean + 1σ, 1.5 × mean, 5 pkt/min)` |
| `SPIKE` | ≥ `max(mean + 2σ, 2 × mean, 10 pkt/min)` |
| `INSUFFICIENT_DATA` | < 3 active capture minutes |

### Tab 2 — Threat Intelligence Reports

Downloads a multi-sheet XLSX workbook (pure Python stdlib — no external Excel dependency):

| Sheet | Contents |
|---|---|
| Overview | Platform summary, capture stats, alert counts, model status |
| Predicted Threats | Module 4 live flow risk scores and endpoints |
| Alert Incidents | Persisted `SecurityAlert` rows |
| Attack Trends | Weekly/hourly event groupings (90-day lookback) |
| Anomaly Findings | Module 3 classified findings with risk scores |

### Tab 3 — Security Metrics

| Metric | Source |
|---|---|
| Detection Accuracy | Module 4 holdout evaluation (labelled as dataset-split estimate) |
| Suspicious Activity Level | Module 3 latest anomaly severity |
| System Availability | Live DB + API health checks |
| Forecast Evidence Coverage | % of live flows with ≥ 3 observed days of history |

### Tab 4 — Attack Trend Monitoring

Groups `SecurityAlert` and `SuspiciousActivityReport` events by weekday and hour over the last 90 days. Time windows appearing on ≥ 2 distinct dates are marked recurring. Historical clustering only — not a prediction of future attacks.

### Key files

```
backend/app/services/analytics_dashboard.py   build_analytics_dashboard()
backend/app/services/analytics_export.py      build_threat_report_xlsx()
backend/app/api/analytics.py                  Dashboard + XLSX download endpoints
frontend/src/pages/AnalyticsDashboardPage.jsx
frontend/src/pages/DashboardPage.jsx          Security Overview (/dashboard)
```

---

## Module 7 — AI Detection

Multi-algorithm benchmark, HDF5 model artifact, multiclass attack classification, per-source behavioral profiling, and unified prediction workflows. Deliberately reuses Module 4's flow extraction and Module 3's anomaly summary.

### Three datasets

| File | Size | Labels |
|---|---|---|
| `ml/data/raw/extracted/cic.csv` | 358 MB | Benign, FTP-BruteForce, SSH-Bruteforce |
| `ml/data/raw/cic_ddos.csv` | 73.5 MB | BENIGN, **DDoS** |
| `ml/data/raw/UNSW_NB15_training-set.csv` | 30.8 MB | Normal + 9 attack categories (Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, Worms) |

Each dataset is loaded independently and merged. Missing or invalid datasets are skipped automatically.

### Training pipeline

1. Load all three datasets → normalise labels → merge.
2. Filter classes with fewer than 10 rows.
3. Compute per-feature medians for missing-value imputation.
4. 75/25 stratified holdout split.
5. 24,000-row CV subset (capped for speed).
6. Train **6 algorithms** in parallel:

| Algorithm | Notes |
|---|---|
| Random Forest | `n_estimators=120, max_depth=18, class_weight=balanced_subsample` |
| Decision Tree | `max_depth=18, class_weight=balanced` |
| Hist Gradient Boosting | `max_depth=10, max_iter=120` |
| K-Nearest Neighbors | Pipeline: `StandardScaler → KNN(k=5)` |
| Logistic Regression | Pipeline: `StandardScaler → LR(max_iter=500, class_weight=balanced)` |
| Neural Network (MLP) | Pipeline: `StandardScaler → MLP(64,32, early_stopping=True)` |

7. Each algorithm gets a **5-fold StratifiedKFold CV** (accuracy, F1 macro, recall macro) and a holdout evaluation.
8. Winner = highest accuracy (tie-broken by F1, then recall).
9. Save winner to `ml/artifacts/module7_ai_detection_model.h5` via **h5py** (HDF5 container holding: model pickle, feature medians, class names, feature names, full benchmark metadata JSON).

> Model is stored as a pickled scikit-learn object inside HDF5 because TensorFlow/Keras is not installed. The `.h5` file format is used as specified.

### Local benchmark (old model — CIC-IDS-2018 only, pre-retraining)

| Algorithm | Accuracy | Macro F1 | 5-Fold CV | Time |
|---|---:|---:|---:|---:|
| **Random Forest ★** | **99.995%** | **99.994%** | 99.992% ± 0.017% | 17.6s |
| Decision Tree | 99.995% | 99.994% | 99.992% ± 0.010% | 1.3s |
| Hist Gradient Boosting | 99.992% | 99.991% | 99.992% ± 0.017% | 16.6s |
| K-Nearest Neighbors | 99.971% | 99.970% | 99.850% ± 0.074% | 8.1s |
| Neural Network (MLP) | 98.584% | 98.183% | 98.746% ± 0.150% | 34.8s |
| Logistic Regression | 96.184% | 95.007% | 96.521% ± 0.262% | 7.6s |

> These numbers are high because the 3-class problem (Benign / FTP-BruteForce / SSH-Bruteforce) is near-perfectly separable. After retraining with all three datasets (12+ classes including DDoS, DoS, Exploits, etc.) accuracy will realistically sit in the 92–97% range depending on class balance.

### Four tabs

| Tab | Contents |
|---|---|
| **Model Training & Comparison** | Dataset status cards · train button (Admin) · winner strip · SVG line chart (Accuracy / F1 / Recall per algo) · CV + holdout table · HDF5 artifact inspector · Module 4 reuse card |
| **Attack Classification** | KPI cards · no-traffic banner · DDoS label warning (pre-retrain) · Interactive Single-Flow Classifier with 4 presets · live flow table with ALL / RISKY / BENIGN / FLOOD filters |
| **Behavioral Analysis** | Feature importance bar chart · per-source IP behavior tags · Module 3 synergy panel · source host profile table (up to 40 hosts) |
| **Prediction Workflows** | 5-step pipeline status · 30-day packet forecast chart (reused from Module 4) · Module 5 alert counts · training audit log |

### Attack classification labels

`DDoS` · `DoS` · `FTP-BruteForce` · `SSH-Bruteforce` · `Generic` · `Exploits` · `Fuzzers` · `Reconnaissance` · `Analysis` · `Backdoor` · `Shellcode` · `Worms` · `Benign`

### Behavioral tags per source IP

`High-Rate Flood Burst` · `Brute-Force Pattern` · `Suspicious Attack Pattern` · `High-Volume Transfer` · `Multi-Protocol Active` · `Low-Rate Probe` · `Normal Activity`

### Key files

```
backend/app/services/ai_detection.py   Full ML pipeline (1,558 lines)
backend/app/api/ai_detection.py        5 endpoints + nan sanitiser
ml/artifacts/module7_ai_detection_model.h5   Saved model (gitignored)
frontend/src/pages/AiDetectionPage.jsx
frontend/src/pages/AiDetectionPage.css
```

---

## Database Schema

### Tables

| Table | Module | Purpose |
|---|---|---|
| `users` | 1 | Accounts with Argon2 password hash, status, clearance level (1–4), notification prefs |
| `roles` | 1 | Named roles (3 pre-seeded) |
| `user_roles` | 1 | Many-to-many: users ↔ roles |
| `teams` | 1 | Operational groups with optional team lead |
| `team_members` | 1 | Many-to-many: teams ↔ users |
| `audit_logs` | 1 | Tamper-evident event log with actor, action, target, status, details JSON |
| `auth_sessions` | 1 | Active JWT sessions (JTI → expiry + revoked_at) |
| `network_capture_sessions` | 2 | One row per TShark capture; interface, start/stop, session-level totals |
| `network_packets` | 2 | One row per packet; BigInteger PK; all metadata fields |
| `suspicious_activity_reports` | 3 | Analyst-submitted reports; PENDING / ACTION_TAKEN / DISMISSED |
| `protected_data_resources` | 3 | Demo resources with clearance levels for denial simulation |
| `security_alerts` | 5 | Deduplicated incidents; fingerprint unique constraint; risk/priority/status |
| `alert_incident_notes` | 5 | Investigation notes linked to an alert |
| `alert_notifications` | 5 | Delivery tracking per user per alert per generation |

### Alembic migrations

```
c776ae254b7c   Module 1 — users, roles, teams, audit_logs, auth_sessions
048722cfd06c   Module 2 — network_capture_sessions, network_packets
b37a2f0c91e4   Module 3 — suspicious_activity_reports
c4e18a7d2b91   Module 3 — security_clearance_level, protected_data_resources
9aad58a0af08   Module 2 — protocol_stack column type fix
d125a87bc901   Module 5 — security_alerts, alert_incident_notes, alert_notifications
```

---

## API Reference

Base URL: `http://127.0.0.1:8000/api/v1`

Interactive docs: `http://127.0.0.1:8000/docs`

### Authentication — `/auth`

| Method | Endpoint | Access | Description |
|---|---|---|---|
| POST | `/auth/login` | Public | Login; returns JWT |
| GET | `/auth/me` | Authenticated | Current user profile |
| POST | `/auth/logout` | Authenticated | Revoke current session |
| POST | `/auth/change-password` | Authenticated | Change password; revokes all sessions |

### Users — `/users`

| Method | Endpoint | Access | Description |
|---|---|---|---|
| GET | `/users` | Administrator | List users |
| POST | `/users` | Administrator | Create user |
| GET | `/users/{id}` | Administrator | Get user |
| PUT | `/users/{id}` | Administrator | Update user |
| PUT | `/users/{id}/status` | Administrator | Activate / deactivate |
| PUT | `/users/{id}/roles` | Administrator | Update user roles |

### Roles, Teams, Audit — `/roles` `/teams` `/audit`

Standard CRUD endpoints for role and team management; audit log listing and detail.

### Network Monitoring — `/network`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/network/interfaces` | List TShark-discovered interfaces |
| POST | `/network/capture/start` | Start capture on selected interface |
| POST | `/network/capture/stop` | Stop active capture |
| GET | `/network/capture/status` | Current capture session status |
| GET | `/network/sessions` | Capture session history |
| GET | `/network/analysis` | Traffic summary for the selected window |
| GET | `/network/packets` | Filtered packet listing |

### Anomaly Detection — `/anomaly`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/anomaly/analysis` | Full anomaly analysis (window_minutes param) |
| GET | `/anomaly/reports` | List suspicious-activity reports |
| POST | `/anomaly/reports` | Submit a report |
| PUT | `/anomaly/reports/{id}/review` | Review a report (Team Lead / Admin) |
| GET | `/anomaly/protected-resources` | List demo protected resources |
| POST | `/anomaly/protected-resources/{key}/access` | Simulate access attempt |
| GET | `/anomaly/clearances` | List user clearance levels |
| PUT | `/anomaly/clearances/{user_id}` | Update clearance level |

### Intrusion Prediction — `/intrusion-prediction`

| Method | Endpoint | Access | Description |
|---|---|---|---|
| GET | `/intrusion-prediction/dataset/status` | All roles | Dataset schema check |
| GET | `/intrusion-prediction/model/status` | All roles | Saved model info + metrics |
| POST | `/intrusion-prediction/model/train` | Administrator | Train / retrain model |
| GET | `/intrusion-prediction/analysis` | All roles | Live flow predictions |

### Alert Management — `/alerts`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/alerts` | List alerts (filterable) |
| GET | `/alerts/{id}` | Alert detail + notes |
| PUT | `/alerts/{id}/status` | Update incident status |
| POST | `/alerts/{id}/notes` | Add investigation note |
| PUT | `/alerts/preferences` | Update notification preferences |
| POST | `/alerts/demo-email` | Send one demo HIGH alert email |

### Analytics Dashboard — `/analytics-dashboard`

| Method | Endpoint | Description |
|---|---|---|
| GET | `/analytics-dashboard/summary` | Full dashboard data (all 4 tabs) |
| GET | `/analytics-dashboard/threat-report.xlsx` | Download XLSX threat report |

### AI Detection — `/ai-detection`

| Method | Endpoint | Access | Description |
|---|---|---|---|
| GET | `/ai-detection/status` | All roles | Dataset + model readiness |
| GET | `/ai-detection/artifact/info` | All roles | HDF5 artifact inspection |
| POST | `/ai-detection/train` | Administrator | Run 6-algorithm benchmark + save winner |
| POST | `/ai-detection/classify-flow` | All roles | Classify one flow with the saved model |
| GET | `/ai-detection/analysis` | All roles | Full live analysis (window_minutes param) |

---

## ML Datasets and Artifacts

### Datasets (placed in `ml/data/raw/`)

| File | Size | Labels | Used by |
|---|---|---|---|
| `extracted/cic.csv` | 358 MB | Benign, FTP-BruteForce, SSH-Bruteforce | Module 4 + 7 |
| `cic_ddos.csv` | 73.5 MB | BENIGN, DDoS | Module 7 |
| `UNSW_NB15_training-set.csv` | 30.8 MB | Normal + 9 attack types | Module 7 |

All dataset files and trained artifacts are listed in `.gitignore` and are never committed.

### Artifacts (auto-generated in `ml/artifacts/`)

| File | Module | Format | Contents |
|---|---|---|---|
| `module4_intrusion_model.joblib` | 4 | joblib (compressed) | Random Forest binary classifier + medians + metadata |
| `module7_ai_detection_model.h5` | 7 | HDF5 (h5py) | Winning sklearn model (pickled) + medians + class names + benchmark metadata |

---

## Local Setup

### Prerequisites

- Python 3.12 on `PATH`
- Node.js 20+ and npm
- PostgreSQL running locally (default database: `netshield_db`)
- Wireshark / TShark installed (for live packet capture)

### 1. Backend

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in your values (see [Environment Variables](#environment-variables)).

Apply migrations and seed:

```powershell
alembic upgrade head
python -m app.db.seed_roles
python -m app.db.seed_admin      # interactive prompt for first admin
```

Start the API:

```powershell
uvicorn app.main:app --reload
# → http://127.0.0.1:8000
# → http://127.0.0.1:8000/docs  (Swagger UI)
```

### 2. Frontend

```powershell
cd frontend
npm install
npm run dev
# → http://localhost:5173
```

### 3. Train the ML models (optional — required for predictions and alerts)

1. Ensure dataset CSVs are in `ml/data/raw/` (see above).
2. Log in as Administrator.
3. Go to **Intrusion Prediction** → click **Train Model**.
4. Go to **AI Detection** → click **Train & Compare Models**.

### 4. Live packet capture

Go to **Network Monitoring** → select an interface → click **Start Capture**. Elevated permissions may be required on Windows for some interfaces.

---

## Environment Variables

Create `backend/.env` based on `backend/.env.example`:

```dotenv
# Application
APP_NAME=NetShield AI
API_VERSION=v1

# Database
DB_HOST=localhost
DB_PORT=5432
DB_NAME=netshield_db
DB_USER=postgres
DB_PASSWORD=your_postgres_password

# Security
SECRET_KEY=replace_with_a_long_random_string_min_32_chars
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Alert worker
ALERT_SCAN_INTERVAL_SECONDS=30

# Email notifications (optional)
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=your@email.com
SMTP_PASSWORD=yourpassword
SMTP_FROM=netshield@yourdomain.com

# SMS notifications (optional)
TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TWILIO_AUTH_TOKEN=your_twilio_auth_token
TWILIO_FROM_NUMBER=+1234567890

# Dataset paths (optional — defaults to ml/data/raw/)
CIC_DATASET_PATH=
CIC_DDOS_DATASET_PATH=
UNSW_DATASET_PATH=
INTRUSION_DATASET_PATH=

# TShark (optional — auto-discovered if on PATH)
TSHARK_PATH=
```

---

## Repository Structure

```
AI-Powered-Network-Anomaly-Detection/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── auth.py              Module 1 — authentication
│   │   │   ├── users.py             Module 1 — user management
│   │   │   ├── roles.py             Module 1 — role management
│   │   │   ├── teams.py             Module 1 — team management
│   │   │   ├── audit.py             Module 1 — audit log
│   │   │   ├── deps.py              Shared — require_roles dependency
│   │   │   ├── network.py           Module 2 — network capture
│   │   │   ├── anomaly.py           Module 3 — anomaly detection
│   │   │   ├── intrusion_prediction.py  Module 4
│   │   │   ├── alerts.py            Module 5 — alert management
│   │   │   ├── analytics.py         Module 6 — analytics dashboard
│   │   │   └── ai_detection.py      Module 7 — AI detection
│   │   ├── core/
│   │   │   ├── config.py            Pydantic settings
│   │   │   └── security.py          JWT + Argon2 utilities
│   │   ├── db/
│   │   │   ├── session.py           SQLAlchemy session factory
│   │   │   ├── base.py              Declarative base
│   │   │   ├── seed_roles.py        Seed 3 roles
│   │   │   └── seed_admin.py        Interactive first-admin creation
│   │   ├── services/
│   │   │   ├── network_capture.py       Module 2
│   │   │   ├── anomaly_detection.py     Module 3
│   │   │   ├── intrusion_prediction.py  Module 4
│   │   │   ├── alert_management.py      Module 5
│   │   │   ├── analytics_dashboard.py   Module 6
│   │   │   ├── analytics_export.py      Module 6 — XLSX export
│   │   │   └── ai_detection.py          Module 7
│   │   ├── schemas/                 Pydantic request/response models
│   │   ├── models.py                Core SQLAlchemy models (Modules 1, 5)
│   │   ├── anomaly_models.py        Module 3 models
│   │   ├── network_models.py        Module 2 models
│   │   └── main.py                  FastAPI app entry point
│   ├── migrations/
│   │   └── versions/                6 Alembic migration files
│   ├── requirements.txt
│   ├── alembic.ini
│   └── .env.example
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── AppLayout.jsx        Sidebar navigation + outlet
│       │   └── ProtectedRoute.jsx   Authentication + role guards
│       ├── context/
│       │   └── AuthContext.jsx      JWT storage + user state
│       ├── pages/
│       │   ├── DashboardPage.jsx    Security Overview
│       │   ├── NetworkMonitoringPage.jsx
│       │   ├── AnomalyDetectionPage.jsx
│       │   ├── IntrusionPredictionPage.jsx
│       │   ├── AlertManagementPage.jsx
│       │   ├── AnalyticsDashboardPage.jsx
│       │   ├── AiDetectionPage.jsx
│       │   ├── LoginPage.jsx
│       │   ├── UsersPage.jsx
│       │   ├── RolesPage.jsx
│       │   ├── TeamsPage.jsx
│       │   ├── AuditLogsPage.jsx
│       │   ├── ManagementPage.jsx
│       │   ├── ProfilePage.jsx
│       │   └── ChangePasswordPage.jsx
│       ├── services/
│       │   └── api.js               Axios client + JWT interceptor
│       └── App.jsx                  React Router routes
│   └── package.json
├── ml/
│   ├── data/raw/                    Dataset CSVs (gitignored)
│   └── artifacts/                   Trained model files (gitignored)
└── README.md
```

---

## Validation Checklist

Run these before every push or release.

### Backend

```powershell
cd backend
python -m compileall app            # syntax check all modules
alembic heads                       # confirm single migration head
```

### Frontend

```powershell
cd frontend
npm run build                       # production build
npm run lint                        # ESLint check
```

### End-to-end (manual)

- Sign in as Administrator, Security Analyst, and Team Lead. Confirm navigation items match the role.
- Start and stop a packet capture. Confirm packets appear in Network Monitoring.
- Review the four Anomaly Detection sections with captured data.
- Train the Module 4 model as Administrator; verify evaluation metrics.
- Train the Module 7 benchmark as Administrator; verify 6-algorithm comparison chart and winner strip. Confirm DDoS label warning disappears after training with all three datasets.
- Trigger the alert worker by having a trained Module 4 model and live flows. Confirm incidents appear in Alert Management.
- Configure SMTP and use **Send one demo email** to verify notification delivery.
- Download the XLSX threat report from Analytics Dashboard and confirm all sheets are populated.
- Submit a suspicious-activity report as Analyst. Review it as Team Lead. Confirm audit log entry.
- Verify that accessing `/users` as a Security Analyst redirects correctly and generates an `ACCESS_DENIED` audit log entry.
