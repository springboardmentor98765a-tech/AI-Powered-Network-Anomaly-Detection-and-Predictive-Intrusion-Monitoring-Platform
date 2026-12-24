# NetShield AI — Network Anomaly Dashboard

FastAPI backend and React/Vite frontend for role-based network monitoring, user/team administration, audit logs, and read-only CIC-IDS 2018 dataset views.

## Project layout

```text
backend/
  app/                 FastAPI routes, database models, auth, templates, and static assets
  .env.example         PostgreSQL and application settings template
  requirements.txt
  run.py
  test_dashboard.py
frontend/
  src/                 React dashboard and sign-in page
  package.json
  vite.config.js       Proxies API and legacy management pages to FastAPI
```

## Requirements

- Python 3.10+
- Node.js 18+
- PostgreSQL (create an empty database named `netshield`)

## Configure PostgreSQL

From `backend`, copy `.env.example` to `.env` and set the PostgreSQL fields to your connection details:

```text
POSTGRES_USER=postgres
POSTGRES_PASSWORD=your_password
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=netshield
```

The password is read separately, so characters such as `@` do not need URL-encoding. Set `SECRET_KEY` to a random secret of at least 32 characters. The application creates its tables and demo accounts in the configured database on startup; it does not fall back to SQLite. Alternatively, you can provide a `DATABASE_URL` environment variable.

### Demo login credentials

These accounts are created when the configured database is empty:

| Role | Email / username | Password | Status |
| --- | --- | --- | --- |
| Administrator | `admin@demo.local` | `Admin@123` | Active |
| Team Lead / Supervisor | `lead@demo.local` | `Lead@123` | Active |
| Security Analyst | `analyst@demo.local` | `Analyst@123` | Active |
| Security Analyst | `meera@demo.local` | `Analyst@123` | Active |
| Inactive test account | `old@demo.local` | `Old@12345` | Inactive; sign-in is rejected |

## Run locally

Start the backend in one terminal:

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
python run.py
```

Edit `backend\.env` before starting if your PostgreSQL username, password, host, or port differ from the example. The API docs are at `http://127.0.0.1:8000/docs`.

Start the frontend in a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL shown in the terminal (normally `http://localhost:5173`). The React dashboard is available at both `/` and `/dashboard`; the development proxy forwards API calls and management/monitoring pages to FastAPI. You can also use the server-rendered pages directly at the backend URL, including its `/dashboard`.

## Sign up

Use **Sign up** on the frontend login page to create an account. A normalized email address can only be registered once, and passwords are stored as hashes. Sign-up requires a matching password confirmation and allows one selection: Security Analyst or Team Lead / Supervisor. Administrator access can only be assigned by an administrator.

## CIC-IDS dataset

The project reads `cic.csv` from the project root (the file is excluded from Git because it is large). If it is stored elsewhere, set `CIC_DATASET_PATH` in `backend\.env`. The **Analytics Dashboard** is available to Administrators, Team Leads, and Security Analysts, with **Traffic Analytics**, **Threat Intelligence Reports**, **Security Metrics**, and **Attack Trend Monitoring** subsections. It and Traffic Monitor immediately show a cached preview of the first 50,000 rows, then replace it with aggregates from the full CSV when analysis completes. The monitoring summary API can aggregate the full CSV directly; server-rendered activity and alert pages inspect the first 50,000 rows and display up to 200 matching records. CIC-IDS 2018 is historical offline traffic data. The **Intrusion Prediction** top-level section contains four subsections: **Threat Prediction** (an SGD logistic classifier trained incrementally over the full CSV with held-out metrics and a manual one-flow scoring form), **Attack Probability Analysis**, **Risk Scoring**, and **Intrusion Forecast** (an empirical hour-of-day baseline). Per-flow scores are uncalibrated classifications, not predictions of future network activity; none of these features monitors live traffic.

## AI Detection Module

The separate **AI Detection Module** is available to Administrators, Team Leads, and Security Analysts. It reads the processed UNSW-NB15 files from `UNSW-NB15\UNSW_NB15_training-set.csv` and `UNSW-NB15\UNSW_NB15_testing-set.csv`; the dataset folder is excluded from Git. The supplied files have the standard train/test row counts and label distributions under the opposite filenames, so the loader detects and corrects that reversal. It excludes the record ID and target fields, scales numeric inputs, and one-hot encodes categorical inputs.

The module contains **Machine Learning Model Training**, **Attack Classification**, **Behavioral Analysis**, and **Prediction Workflows**. Training compares Logistic Regression, Decision Tree, Random Forest, Extra Trees, and KNN on a reproducible stratified held-out sample. The four tree/linear models use the training split; KNN is capped at 5,000 training rows for runtime. The UI shows accuracy, macro precision/recall/F1, attack recall, ROC-AUC, per-class results, confusion matrices, and a metric chart. The top classifier is ranked by macro F1, with attack recall and accuracy as tie-breakers. MiniBatch K-Means is reported separately with clustering metrics, not classifier accuracy. Behavioral analysis uses both dataset splits; prediction examples are held-out flows. This is offline model evaluation, not a live intrusion detector. Model training results are cached in memory until retraining or backend restart.

The **Incident Management** section is restricted to Team Leads and Administrators and contains three subsections: **Real-Time Threat Alerts** (currently a historical CIC-IDS sample, refreshed every 30 seconds; live telemetry is not connected), **Alert Prioritization** (filter and set alert priority), and **Incident Management** (assign incidents to an active Analyst or Team Lead by name, add triage notes, and track status through resolution). It lists up to 200 suspicious records from the first 50,000 dataset rows and persists incident priority, assignment, triage notes, and resolution state. Assigning an incident sends an in-app notification only to the selected person. Resolving an incident requires a resolution message, which is sent only to that assigned person. Analysts, Team Leads, and Administrators can open the dashboard bell for their notifications and enable desktop popups. Analysts also receive updates when a Lead/Admin reviews one of their suspicious-activity reports. Clicking an incident notification opens the Incident Management subsection; clicking a report notification opens Network Analysis → Suspicious Activity. Browser notification permission is required for OS popups; an in-app popup is also shown. This is authenticated polling, not Web Push: notifications do not arrive while the app/browser is closed. The CIC-IDS file is historical data, so real-time threat detection needs a live telemetry ingestion source.

## Tests

```powershell
cd backend
pytest -q
```
