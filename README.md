# NetShield AI — AI-Powered Network Anomaly Detection & Predictive Intrusion Monitoring Platform

NetShield AI is a full-stack cybersecurity SOC monitoring platform integrating **Next.js + TypeScript + Tailwind CSS**, **FastAPI + SQLAlchemy + Alembic (PostgreSQL)**, **Scikit-learn / XGBoost (CICIDS2017)**, and **Wireshark/TShark packet flow telemetry**.

> **Disclaimer**: NetShield AI provides AI-assisted security screening and anomaly risk assessment. It does not guarantee or certify that a future cyberattack will occur.

---

## Live Deployment

- **Link 1:** https://netshield-ai-kappa.vercel.app
- **Link 2:** https://netshield-ai-yasaswi6.vercel.app

---

## Project Structure

```
NetworkAnomalyPlatform/
├── frontend/          # Next.js (App Router), TypeScript, Tailwind CSS, Recharts, Lucide Icons
├── backend/           # FastAPI REST & WebSocket API, SQLAlchemy ORM, Alembic Migrations
├── ml_engine/         # CICIDS2017 Preprocessing, Isolation Forest & Classifier Training, Inference
├── network_sensor/    # Wireshark/TShark Interface Discovery, Flow & Feature Extraction
├── docs/              # Architecture & Module Documentation
├── .env.example       # Environment Variable Template
└── README.md
```

---

## Setup & Execution

### 1. Environment Variables
Copy `.env.example` to `backend/.env` and configure:
- `DATABASE_URL`: PostgreSQL URL (`postgresql+psycopg2://user:pass@localhost:5432/netshield_ai`) — defaults to local SQLite only if `sqlite:///...` is set for local zero-config dev.
- `SECRET_KEY`: Strong JWT signing secret.
- `CICIDS2017_DIR`: Path to the 8 CICIDS2017 CSV files (default `C:\Users\home\Downloads\ML_proj`).

### 2. ML Preprocessing & Anomaly Model Training (CICIDS2017)
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform
.\backend\venv\Scripts\python.exe -m ml_engine.preprocessing.preprocess_cicids2017
.\backend\venv\Scripts\python.exe -m ml_engine.training.train_models
```

### 3. Database Migrations (Alembic)
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\backend
..\backend\venv\Scripts\python.exe -m alembic upgrade head
```

### 4. Start Backend API & WebSocket Server
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\backend
.\venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- API Docs: `http://127.0.0.1:8000/docs`

### 5. Start Next.js SOC Dashboard
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\frontend
npm run dev
```
- Dashboard URL: `http://localhost:3000`

### 6. Optional: Run Standalone Local TShark Network Sensor
*(Requires Wireshark / TShark installed and capture permissions on the monitored interface)*
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform
.\backend\venv\Scripts\python.exe -m network_sensor.capture --list-interfaces
.\backend\venv\Scripts\python.exe -m network_sensor.capture --interface "<interface>" --username "<user>" --password "<pass>"
```
Or analyze a `.pcap` file directly:
```powershell
.\backend\venv\Scripts\python.exe -m network_sensor.capture --pcap "path\to\capture.pcap" --username "<user>" --password "<pass>"
```
