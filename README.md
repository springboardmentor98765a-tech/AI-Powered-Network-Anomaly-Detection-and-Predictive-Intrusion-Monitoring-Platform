# NetShield AI

> AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform

NetShield AI is a SOC-style network security application for collecting network-flow metadata, identifying anomalies, predicting attack categories, calculating risk, generating alerts, and managing incidents. It combines a FastAPI backend, a Next.js dashboard, SQLAlchemy persistence, and machine-learning models.

It was built as an Infosys Springboard internship project. Traffic comes from an authorised `tshark` live sensor, uploaded flow datasets, or Wireshark packet-list CSV exports. A new installation starts empty: it has no default accounts and no generated traffic.

## Contents

- [Features](#features)
- [Architecture and flow](#architecture-and-flow)
- [Project modules](#project-modules)
- [Prerequisites](#prerequisites)
- [Local setup](#local-setup)
- [Accounts](#accounts)
- [Traffic ingestion](#traffic-ingestion)
- [Optional live sensor](#optional-live-sensor)
- [API overview](#api-overview)
- [Security controls](#security-controls)
- [Testing](#testing)
- [Docker deployment](#docker-deployment)
- [First use](#first-use)
- [Limitations](#limitations)
- [Final submission checklist](docs/FINAL_SUBMISSION_CHECKLIST.md)
- [Demo rehearsal runbook](docs/DEMO_REHEARSAL.md)

## Features

- JWT authentication with bcrypt password hashing.
- Role-based access control for viewer, analyst, team lead, and administrator roles.
- Pending-registration review and administrator approval workflow.
- User, team, and audit-log administration.
- Network-flow monitoring with protocol, packet, byte, IP, port, direction, and timeline statistics.
- Backend-driven traffic filters for IPs, protocol, port, prediction, minimum risk, and threats only.
- Dataset support for project-flow CSV, CICFlowMeter/CICIDS exports, and Wireshark packet-list CSV exports.
- AI models trained on **CICIDS2017 and UNSW-NB15**: 98.9% accuracy on unseen CICIDS2017 flows, 92.8% on both datasets together ([results](#model-results)).
- Two anomaly detectors and two attack classifiers are trained and compared; the best of each is used.
- AI detection page: step-by-step prediction tester, behavioural analysis per computer, results per dataset, retraining.
- Testing & performance page: validation on held-out flows with known answers, load-test results, response times, deployment status.
- Risk scoring, severity assignment, threat-intelligence matching, and automatic alerts.
- Alert correlation, incident investigation, ownership, notes, and lifecycle management.
- Threat-intelligence views, model metrics, detection reports, and short-horizon intrusion forecasting.
- Optional administrator-controlled metadata-only `tshark` sensor.
- Docker Compose configuration for PostgreSQL, FastAPI, and Next.js.

## Architecture and flow

```text
Traffic source
  ├─ Project/CICIDS flow CSV
  ├─ Wireshark packet-list CSV
  └─ Optional tshark sensor
          ↓
Validation, header mapping, and flow aggregation
          ↓
Feature extraction
          ↓
Anomaly detection (trained on normal traffic only)
          ↓
Attack classification and threat-intelligence lookup
          ↓
Risk score and severity
          ↓
Database: traffic flows, alerts, incidents, audit logs
          ↓
SOC dashboard, analytics, reports, and investigation workflows
```

## Project modules

### 1. User management and secure access

- Login with username or email.
- bcrypt password hashing and verification.
- Expiring JWT access tokens for protected APIs.
- Viewer, analyst, team lead, and admin permissions enforced by the backend.
- Registration requests remain inactive until approved by an administrator.
- User administration, team administration, and audit logging.

### 2. Network monitoring and traffic analysis

- Persisted network-flow records with source/destination addresses, ports, protocols, packets, bytes, duration, and TCP flags.
- Protocol distribution, unknown protocol identification, top IPs, top ports, traffic timelines, and inferred traffic direction.
- Shared backend filters ensure that charts and flow tables use the same filtered data.

### 3. Dataset ingestion and preprocessing

- File extension, MIME type, 10 MiB upload-size, and 5,000-row limits.
- Project-flow and CICIDS/CICFlowMeter column mapping.
- Wireshark packet-list parsing with UTF-8, UTF-8 BOM, Windows-1252, and Latin-1 support.
- Support for comma, semicolon, and tab delimiters, quoted `Info` fields, header variations, and packet-to-flow aggregation.
- Per-row rejection reporting without exposing internal parser errors to the user.

### 4. Anomaly detection and intrusion prediction

- An anomaly detector identifies flows that differ from learned normal behaviour. Isolation Forest and a nearest-normal distance detector are compared and the better one is kept.
- Classifier predicts `BENIGN`, `DDoS`, `PortScan`, `BruteForce`, `WebAttack`, or `Botnet` behaviour.
- Model metrics, model report, and controlled administrator retraining endpoints.

### 5. Risk, alerts, and incidents

- Risk score and severity combine anomaly status, attack confidence, destination-port context, and threat-intelligence matches.
- Suspicious flows create prioritised alerts.
- Analysts can acknowledge, resolve, bulk-update, correlate, and convert alerts into incidents.
- Incident lifecycle: `open` → `investigating` → `contained` → `closed`.

### 6. Analytics and threat intelligence

- Traffic volume, attack share, severity, anomaly, and alert dashboards.
- Top attackers, targeted services, known-bad IP indicators, attack trends, and forecasting.
- Downloadable threat-intelligence and detection reports.

### 7. AI detection

- Model training on CICIDS2017 and UNSW-NB15 with balanced sampling, and separate scores per dataset.
- Attack classification: Random Forest and XGBoost are compared by macro-F1.
- Behavioural analysis: a profile per source IP (ports touched, login attempts, targets) compared with a typical host.
- Prediction workflow: **AI detection** shows each step for one flow, from arrival to risk score.

### Weeks 7 and 8: testing, optimisation, and deployment

- Validation: 3,000 real CICIDS2017 flows are kept out of training, and the model in use is checked against their correct answers.
- `python -m app.benchmark` measures processing speed, alert delay, and response time with up to 50 users.
- Automated API coverage for login, role enforcement, CORS, traffic statistics, filters, uploads, Wireshark parsing, alerts, incidents, and registration approval.
- Production frontend build verification.
- Docker Compose stack for PostgreSQL, backend, and frontend.

## Repository structure

```text
.
├── .env.example                # Docker/production environment template
├── .gitignore
├── backend/
│   ├── .dockerignore
│   ├── Dockerfile
│   ├── app/
│   │   ├── ml/                 # features, training, predictor, novelty, behavior, risk, autoencoder, synthetic data
│   │   ├── routers/            # alerts, analytics, auth, detection, system, traffic, users
│   │   ├── services/           # live sensor, ML pipeline, notifier, threat intelligence, validation
│   │   ├── __init__.py
│   │   ├── audit.py            # Audit-log helper
│   │   ├── benchmark.py        # CLI: speed and load test
│   │   ├── auth.py             # JWT and RBAC dependencies
│   │   ├── config.py           # Environment-based settings
│   │   ├── create_admin.py     # CLI: create/reset an administrator (production bootstrap)
│   │   ├── database.py         # SQLAlchemy engine, sessions, migration helper
│   │   ├── main.py             # FastAPI application
│   │   ├── models.py           # SQLAlchemy models
│   │   └── schemas.py          # Pydantic request/response schemas
│   ├── models/
│   │   ├── detection_report.md # Generated ML report
│   │   ├── metrics.json        # Generated ML metrics
│   │   ├── netshield_models.joblib # Trained model bundle (included, about 5 MB)
│   │   ├── performance.json    # Result of the last speed and load test
│   │   └── validation_flows.csv # 3,000 CICIDS2017 flows kept out of training, used to check the model
│   ├── tests/
│   │   ├── __init__.py
│   │   ├── conftest.py         # Points tests at a temporary database
│   │   ├── test_anomaly_detection.py # ML training/threshold tests
│   │   ├── test_ai_module.py   # Dataset loading, models, behaviour analysis, performance API
│   │   ├── test_notifier.py    # Email alert tests
│   │   └── test_api.py         # API and import workflow tests
│   ├── threat_feed.csv         # Known-bad IP list (empty: add your own feed)
│   ├── netshield.db            # Generated local SQLite database (not in Git)
│   └── requirements.txt
├── frontend/
│   ├── .dockerignore
│   ├── .env.local              # Local API URL; create/update locally, do not commit secrets
│   ├── app/
│   │   ├── alerts/page.js
│   │   ├── dashboard/page.js
│   │   ├── detection/page.js   # Module 7: AI detection
│   │   ├── incidents/page.js
│   │   ├── intelligence/page.js
│   │   ├── system/page.js      # Weeks 7-8: testing and performance
│   │   ├── teams/page.js
│   │   ├── traffic/page.js
│   │   ├── users/page.js
│   │   ├── globals.css
│   │   ├── layout.js
│   │   └── page.js             # Login and registration route
│   ├── components/
│   │   ├── AppShell.js
│   │   ├── Charts.js
│   │   └── ui.js
│   ├── lib/
│   │   ├── api.js              # Backend client and session helpers
│   │   └── usePolling.js
│   ├── Dockerfile
│   ├── jsconfig.json
│   ├── next.config.js
│   ├── package.json
│   ├── package-lock.json
│   ├── postcss.config.js
│   └── tailwind.config.js
├── docs/
│   └── DEPLOYMENT.md
├── LICENSE
├── docker-compose.yml
└── README.md

Generated local folders omitted above: `backend/.venv/`, `backend/app/__pycache__/`, `backend/.pytest_cache/`, `frontend/node_modules/`, and `frontend/.next/`.
```

## Prerequisites

- Python 3.11 or newer (tested with 3.12 and 3.13).
- Node.js 20 or newer and npm.
- Git.
- Optional: Docker Desktop for container deployment.
- Optional: Wireshark/tshark for packet-list export or live metadata collection.

## Local setup

**Windows:** install Python 3.12 and Node.js LTS, double-click `setup-windows.bat` once, then use `start-windows.bat` each time. The steps below are for macOS and Linux.

### 1. Clone the repository

```bash
git clone https://github.com/springboardmentor98765a-tech/AI-Powered-Network-Anomaly-Detection-and-Predictive-Intrusion-Monitoring-Platform.git
cd AI-Powered-Network-Anomaly-Detection-and-Predictive-Intrusion-Monitoring-Platform
```

### 2. Configure and start the backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m app.create_admin --username admin --email admin@example.com
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> **`zsh: command not found: python`?** On macOS, plain `python` exists only while the virtual environment is active, so run `source .venv/bin/activate` first (your prompt then starts with `(.venv)`). If it is active and `python` is still missing, the project folder was moved after `.venv` was created: delete `backend/.venv` and run the four commands above again.
>
> `scikit-learn` and `xgboost` are pinned to the versions that built `models/netshield_models.joblib`. If you upgrade them, retrain (see below).

`create_admin` creates the local SQLite database and asks for the administrator password (hidden while you type). The backend then loads the included model.

Useful local URLs:

- API health: <http://localhost:8000/api/health>
- Interactive API documentation: <http://localhost:8000/docs>

### 3. Configure and start the frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Create or update `frontend/.env.local` without replacing other settings:

```dotenv
NEXT_PUBLIC_API_URL=http://localhost:8000
```

Open <http://localhost:3000>.

> Do not use `http://localhost:3000` as `NEXT_PUBLIC_API_URL`; the frontend must call the backend on port `8000`.

### 4. Optional model training

The trained model is included, so you can skip this step. To train it again, download the datasets into one folder:

```text
datasets/
├── CICIDS2017/     # the "MachineLearningCSV" files, for example Tuesday-WorkingHours.pcap_ISCX.csv
└── UNSW-NB15/      # the official train and test CSV files
```

CICIDS2017 comes from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html) and UNSW-NB15 from [UNSW Canberra](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Both are free for research. Do not commit them: they are large.

Set `DATASET_DIR=/path/to/datasets` in `backend/.env` (default: `backend/datasets`). Then run this from `backend/` with the virtual environment active, or use **AI detection → Retrain models** as an administrator:

```bash
python -m app.ml.train --datasets
```

Without datasets, `python -m app.ml.train` trains on synthetic data. This **replaces the real-data model**, so use it only for experiments. The Retrain button refuses to do that.

Optional deep-learning comparison (needs `pip install tensorflow`):

```bash
python -m app.ml.autoencoder
```

#### Model results

Measured on real rows the models never saw (25% of the sample, about half of them attacks):

| Test data | Accuracy | Macro F1 | Attacks caught | False alarms |
| --- | --- | --- | --- | --- |
| CICIDS2017 (15,001 rows) | 98.9% | 97.6% | 99.5% | 1.6% |
| UNSW-NB15 (14,999 rows) | 86.7% | 67.4% | 94.7% | 3.6% |
| Both together | 92.8% | 89.8% | 97.1% | 2.6% |

UNSW-NB15 is harder: its files have no port numbers, and its attack names only roughly match the six classes used here (for example, `Exploits` is mapped to `WebAttack`; types without a match, such as `Fuzzers` and `Generic`, are left out). Training and test rows come from the same recordings, so expect different results on another network.

### 5. Optional email alerts for alerts and incidents

```bash
cp .env.example .env      # run inside backend/, then edit backend/.env
```

Fill in `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` and `ALERT_EMAIL_TO` (several addresses separated by commas). For Gmail use `smtp.gmail.com`, port `587`, and a 16-letter **App Password** (Google Account → Security → 2-Step Verification → App passwords), never your normal password. Check it with:

```bash
python -m app.services.notifier
```

On a host that blocks SMTP (such as Render's free plan), use [Brevo](https://www.brevo.com) instead: verify a sender address there, then set `BREVO_API_KEY`, `ALERT_EMAIL_FROM` (the verified sender) and `ALERT_EMAIL_TO`.

Then restart the backend. You get an email for every live sensor alert (Medium, High or Critical), one summary for each uploaded file that produces alerts, and one for each new incident. Emails go out in the background, live alerts are limited to `ALERT_EMAIL_MAX_PER_HOUR` (default 30), and repeats of the same attack from the same IP are muted for `ALERT_EMAIL_COOLDOWN_MINUTES` (default 15). For Docker, put the same keys in the root `.env`. `backend/.env` is ignored by Git.

## Accounts

There are no default accounts. Create the first administrator from `backend/`, with the virtual environment active:

```bash
python -m app.create_admin --username admin --email admin@example.com
```

Run it again with the same username to reset that password. Other people register on the sign-in page and an administrator approves them under **User administration**.

For a deployment without interactive Shell access, set `BOOTSTRAP_ADMIN_USERNAME`,
`BOOTSTRAP_ADMIN_EMAIL`, and `BOOTSTRAP_ADMIN_PASSWORD` in the service environment,
then redeploy once. The first startup creates the administrator only when no active
administrator exists. Sign in, remove `BOOTSTRAP_ADMIN_PASSWORD` from the service
environment, and redeploy again. The password is never printed in startup logs.

## Threat-intelligence feed

`backend/threat_feed.csv` lists known-bad IP addresses with the columns `ip,tag,country`. It is empty on purpose: reputation data must be current and come from a source you trust. A free option is the [Feodo Tracker blocklist](https://feodotracker.abuse.ch/blocklist/) by abuse.ch; copy its addresses into the `ip` column. The file is read again when it changes, without a restart.

## Traffic ingestion

### Supported CSV inputs

| Format | Support |
| --- | --- |
| Project flow CSV | Supported when required ML features are present. |
| CICFlowMeter/CICIDS CSV | Supported through existing feature-column mapping. |
| Wireshark packet-list CSV | Supported after exporting packet dissections as CSV. |
| Native `.pcap` / `.pcapng` | Not uploaded directly; export as Wireshark CSV first. |

### Wireshark CSV import

1. Open an authorised capture in Wireshark.
2. Optionally filter displayed traffic, for example `tcp or udp or icmp`.
3. Choose **File → Export Packet Dissections**.
4. Choose **CSV** and include column headings.
5. Keep packet-list fields equivalent to `No.`, `Time`, `Source`, `Destination`, `Protocol`, `Length`, and `Info`.
6. Sign in as an analyst, open **Network traffic**, and upload the CSV.

To check the AI with known answers, use **Download validation file** in the upload panel and upload that file. It holds 200 real CICIDS2017 flows with their correct labels, and the app reports how many it got right. These rows are stored like any other upload.

Wireshark's `Protocol` column shows the top protocol it recognised (`TLSv1.3`, `HTTP`, `DNS`, `QUIC` ...). The importer maps these back to their transport protocol (TCP or UDP) so one conversation stays one flow.

The importer supports quoted `Info` values containing commas and maps packets into bidirectional flows. Forward and reverse packets/bytes, duration, TCP flags, and rates are derived only from available packet metadata. Rows with invalid IPs, timestamps, lengths, or ports are rejected safely.

Only upload captures from networks that you are authorised to monitor. Avoid collecting passwords, private messages, or customer data.

## Optional live sensor

The optional sensor uses Wireshark’s `tshark` command-line tool. It is disabled by default and collects metadata only: timestamps, IPs, ports, protocol, frame length, and TCP flags. It does not intentionally collect packet payloads.

1. Install Wireshark/tshark and make sure `tshark --version` works in the backend terminal.
2. Set the authorised interface before starting the backend:

```bash
export LIVE_SENSOR_INTERFACE=en0
export LIVE_SENSOR_ENABLED=false
```

3. Sign in as an administrator.
4. Open **Network traffic** and use **Optional live sensor** to start or stop collection.

`LIVE_SENSOR_ENABLED=true` starts the configured sensor automatically when the backend starts. Use that setting only after confirming capture permissions and network authorisation. Sensor start/stop events are included in audit logs.

## API overview

All endpoints except login, registration, and health require a bearer token.

| Area | Examples |
| --- | --- |
| Health | `GET /api/health` |
| Authentication | `POST /api/auth/login`, `POST /api/auth/register`, `GET /api/auth/me` |
| Traffic | `GET /api/traffic/flows`, `GET /api/traffic/stats`, `POST /api/traffic/upload`, `POST /api/traffic/analyze` |
| Live sensor | `GET /api/traffic/sensor/status`, `POST /api/traffic/sensor/start`, `POST /api/traffic/sensor/stop` |
| Analytics | `GET /api/analytics/overview`, `GET /api/analytics/timeline`, `GET /api/analytics/threat-intel` |
| Detection | `GET /api/detection/metrics`, `GET /api/detection/behavior`, `GET /api/detection/validation`, `GET /api/detection/forecast`, `POST /api/detection/retrain` |
| Performance | `GET /api/system/performance` |
| Alerts/incidents | `GET /api/alerts`, `POST /api/incidents`, `PATCH /api/incidents/{id}` |
| Administration | `GET /api/users`, `GET /api/teams`, `GET /api/audit-logs` |

See <http://localhost:8000/docs> for the live OpenAPI contract and complete request/response schemas.

## Security controls

- bcrypt password hashing; plain-text passwords are not stored.
- Signed, expiring JWT access tokens.
- Backend-enforced role-based permissions.
- Pending registration approval; public registration cannot self-assign admin access.
- Failed-login rate limiting: 10 failed attempts per IP per minute.
- Registration rate limiting: 5 attempts per IP per minute.
- CORS permits configured origins only; credentialed wildcard origins are rejected.
- File type, MIME type, size, row-count, header, numeric-value, port, and IP validation for imports.
- Production startup requires an explicit `SECRET_KEY`.
- No default accounts or passwords exist; the first administrator is created from the command line.
- Audit records for authentication and sensitive administrative actions.

This is a source-level security review and local automated validation, not a penetration test or a claim of production certification.

## Configuration

Important backend environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENVIRONMENT` | `development` | Set to `production` for production safeguards. |
| `DATABASE_URL` | Local SQLite database | SQLAlchemy database URL. |
| `SECRET_KEY` | Development-only value | Required in production for JWT signing. |
| `CORS_ORIGINS` | Local frontend origins | Comma-separated allowed origins. |
| `DATASET_DIR` | `backend/datasets` | Folder with `CICIDS2017/` and `UNSW-NB15/` for retraining. |
| `THREAT_FEED_PATH` | `backend/threat_feed.csv` | Known-bad IP list with the columns `ip,tag,country`. |
| `LIVE_SENSOR_ENABLED` | `false` | Starts tshark sensor at backend startup. |
| `LIVE_SENSOR_INTERFACE` | `en0` | Authorised interface for tshark metadata collection. |
| `NETSHIELD_INTERNAL_CIDRS` | Private ranges | Used for traffic-direction inference. |

Never commit production secrets, database passwords, or real `.env` files.

## Testing

### Backend

```bash
cd backend
source .venv/bin/activate
python -m pytest -q
```

The test suite (44 tests) covers health, CORS, authentication, failed-login handling, RBAC, team-lead approval, sensor permissions, dashboard APIs, analytics totals, incidents, traffic statistics, filters, project CSV uploads, Wireshark upload parsing (UTF-8 BOM, quoted `Info` fields, Windows-1252, TLS/HTTP rows), empty first start, threat feed, admin bootstrap, email-alert cooldown, `.env` loading, the training pipeline, dataset loading, behavioural analysis, and model validation.

Tests always use a temporary database (see `tests/conftest.py`), so running them never changes your development `netshield.db`.

### Speed and load test

```bash
python -m app.benchmark
```

It uses a temporary database and its own server, and saves the result for the **Testing & performance** page. Last result on a 10-core Mac: about 5,800 flows per second through the full pipeline, 1.7 ms from flow to saved alert, and 114 ms (95th percentile) with 50 users at once.

### Frontend production build

```bash
cd frontend
npm run build
```

The scripts use webpack. Turbopack's cache breaks on exFAT drives, where macOS adds `._*` files.

## Docker deployment

For Vercel, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

The repository includes PostgreSQL, FastAPI, and Next.js services.

```bash
cp .env.example .env
# Edit .env: set unique POSTGRES_PASSWORD and SECRET_KEY values.
docker compose up --build
# In a second terminal, create the first administrator (you will be asked for a password):
docker compose exec backend python -m app.create_admin --username admin --email admin@example.com
```

The Docker stack runs in production mode and requires explicit secrets. Read [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before using cloud infrastructure.

Before public deployment:

- Use HTTPS through a reverse proxy or managed load balancer.
- Store secrets in a managed secret store.
- Use exact HTTPS origins in `CORS_ORIGINS`.
- Restrict database access to backend services.
- Use a managed database backup strategy.
- Run tests and a production build in CI.

## First use

1. Create the administrator, start the backend and the frontend, and sign in.
2. Open **Network traffic**. Start the live sensor on an authorised network, or upload a CSV file.
3. Open **Dashboard** for traffic, attacks, severity, and the forecast.
4. Handle results in **Alerts**, and escalate related alerts to **Incidents**.
5. Open **AI detection** for behavioural analysis and model results, and **Testing & performance** for validation and speed.
6. Approve new people in **User administration** and add a threat feed if you have one.

## Limitations

- Benchmark scores on public datasets do not guarantee the same result on another network.
- Native `.pcap` and `.pcapng` uploads are not parsed directly. Export the packet list from Wireshark as CSV.
- The threat feed is empty until you add one. Without it, no traffic is marked as known-bad.
- The live sensor does not run inside the Docker containers. It requires a local tshark installation, OS capture permission, and explicit network authorisation.
- Deployment configuration is included, but cloud deployment requires your own cloud account, DNS, secrets, and operational review.
- This project should not be used as the sole security control for a production network.

## Dataset credits

- CICIDS2017: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018. `backend/models/validation_flows.csv` contains 3,000 rows derived from it.
- UNSW-NB15: N. Moustafa, J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems", MilCIS 2015.

## License

See [LICENSE](LICENSE).
