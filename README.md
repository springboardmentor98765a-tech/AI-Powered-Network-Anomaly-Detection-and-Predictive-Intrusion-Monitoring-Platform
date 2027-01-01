# NetShield AI

**AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform**

Submission checkpoint: January 1, 2027 — functional development prototype, not a production-certified intrusion detection system.

## Overview

NetShield AI combines historical network traffic analysis, authorized local packet monitoring, experimental machine learning, historical risk forecasting and security operations in a React/FastAPI application backed by PostgreSQL.

## Implemented capabilities

| Area | Capability |
|---|---|
| Authentication | Registration, account approval, Argon2 password hashing, JWT cookies, session revocation and role-based access |
| Historical monitoring | Parquet-backed summaries, pagination, timelines and CSV export |
| Live monitoring | Scapy/Npcap capture of IP metadata, bounded flow tracking, experimental IPv4 TCP inference |
| AI detection | CIC-IDS2018 Random Forest and Isolation Forest; CICIDS2017 and UNSW-NB15 multiclass classifiers |
| Forecasting | Historical risk windows, chronological validation, persistence/trend comparison |
| Security operations | Alerts, correlation, risk prioritization, incidents, response tasks and notifications |
| Reporting | Historical exports, operational analytics and reporting interfaces |

## Architecture

```text
React / Vite dashboard
         | authenticated REST requests
FastAPI backend
   |-- PostgreSQL: users, sessions and security operations
   |-- Parquet datasets: historical monitoring and replay
   |-- ML artifacts: classification and anomaly scoring
   |-- Historical forecast: risk windows and baseline comparison
   `-- Scapy / Npcap: authorized local packet metadata and flow inference
```

## Local installation (Windows PowerShell)

Use Python 3.13 (the development deployment used 3.13.7), Node.js LTS, PostgreSQL and Git. Install Npcap separately for authorized Windows live capture. Create a local PostgreSQL database named `netshield` and configure a dedicated database account.

From the repository root:

```powershell
py -3.13 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt -r backend/requirements-live.txt
Copy-Item backend/.env.example backend/.env
Copy-Item frontend/.env.example frontend/.env
& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Edit `backend/.env` with your local database URL and newly generated JWT secret. Keep `SECURE_COOKIES=false` only for local HTTP. Leave both Google credential values empty unless OAuth is configured. Never commit actual environment files or credentials. Use HTTPS and secure cookies for deployed applications.

### Dataset and model preparation

Obtain authorized copies of the required datasets from their providers. Dataset redistribution rights and the provenance of any third-party mirrors must be checked independently. The development CIC-IDS2018 subset contains FTP/SSH brute-force and benign traffic; it is not the complete collection.

Expected raw inputs:

- `backend/data/cic.csv`: CIC-IDS2018 subset with the columns expected by the preprocessing and ML feature scripts.
- `backend/data/cicids2017/`: CICIDS2017 CSV files.
- `backend/data/unsw_nb15/`: `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv`.

From `backend/` (fresh artifact preparation):

```powershell
& ..\.venv\Scripts\python.exe -m app.preprocess_dataset
& ..\.venv\Scripts\python.exe -m app.monitoring
& ..\.venv\Scripts\python.exe -m app.ml.train_classifier
& ..\.venv\Scripts\python.exe -m app.ml.train_anomaly_detector
& ..\.venv\Scripts\python.exe -m app.ml.train_module7 --dataset both
```

The monitoring snapshot must be regenerated when its underlying dataset changes; the snapshot builder refuses to overwrite an existing snapshot. Historical inference can fall back to the raw CIC CSV; optionally create the optimized historical Parquet file from `backend/`:

```powershell
& ..\.venv\Scripts\python.exe -c "import pandas as pd; from app.ml.features import FEATURE_COLUMNS; pd.read_csv('data/cic.csv',usecols=FEATURE_COLUMNS+['Timestamp','Label'],low_memory=False).to_parquet('data/processed/historical_ai.parquet',compression='snappy',index=False)"
```

Training produces local joblib models and evaluation JSON under `backend/ml_artifacts/`. Only load trusted model artifacts. Retraining can change scores and requires renewed threshold calibration and evaluation. The configured Isolation Forest threshold is experimental and is not guaranteed appropriate for newly trained models.

### Run the application

Backend terminal, from repository root:

```powershell
cd backend
& ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

After schema initialization, use a separate terminal in `backend/` to create local development accounts if needed:

```powershell
& ..\.venv\Scripts\python.exe -m app.seed_users
```

Confirm only a development database and enter strong passwords interactively. Do not seed these accounts in production.

Frontend terminal, from repository root:

```powershell
cd frontend
npm install
npm run dev
```

Application: `http://localhost:5173`. API documentation: `http://localhost:8000/docs`. Keep the frontend and API hostnames consistent for local authentication cookies.

## Verification

From repository root:

```powershell
& .\.venv\Scripts\python.exe -m pip check
& .\.venv\Scripts\python.exe -m compileall -q backend/app backend/tests
Push-Location backend
try { & ..\.venv\Scripts\python.exe -m pytest tests -q } finally { Pop-Location }
& .\scripts\run_all_tests.ps1
& .\scripts\run_postgres_tests.ps1
```

Use local PostgreSQL for the integration runner. Its database account needs permission to create and drop an isolated temporary database. The runner must not be pointed at production infrastructure.

Results reported on January 1, 2027, for commit `9eb6805`:

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Backend regression | 34 | 0 | 0 |
| Baseline QA | 11 | 0 | 13 |
| PostgreSQL QA | 9 | 0 | 6 |

These are 54 successful executions, with overlapping coverage. The frontend production build succeeded and the temporary QA database was dropped. Local adapter discovery and actual packet capture were manually observed. Full browser acceptance and deployment/performance testing were not established. The QA release-readiness status remains NOT ESTABLISHED.

## Security and limitations

- Capture only interfaces and networks you are authorized to monitor. Live capture is local to the backend host, not the remote browser. Remote capture agents are not implemented.
- Live AI is experimental; UDP and IPv6 are monitoring-only. High anomaly rates on ordinary traffic have been observed. An anomaly is not proof of an attack. Keep automatic review alerts disabled unless deliberately testing them.
- Historical dataset labels are not live attack detections. Classifier scores are not calibrated attack probabilities. Forecasts are experimental historical risk estimates, not guarantees of future attacks.
- Shared operational records retain administrator restrictions; complete tenant isolation has not been implemented.
- Google OAuth requires explicit configuration; password recovery and full production account security are incomplete.
- The cloud prototype has previously exceeded its memory allocation. Sustained cloud stability has not been established. Docker and versioned database migrations remain future work.
- Dependency deprecation and frontend chart bundle size warnings remain. Fresh installation and complete model regeneration have not been independently verified for this checkpoint.

## Repository hygiene

Keep credentials, local databases, virtual environments, node_modules, temporary administration scripts, raw datasets and unapproved generated artifacts out of shared Git history. Preserve authorized datasets and model artifacts separately when necessary. Commit to the assigned development branch rather than the mentor repository's main branch.
