# Running NetShield AI (Milestones 1–3)

### 1. Backend Terminal (FastAPI + WebSockets)
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\backend
.\venv\Scripts\activate
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Or double-click `run_backend.bat`.

- **Backend API Root**: http://127.0.0.1:8000
- **Swagger API Docs**: http://127.0.0.1:8000/docs
- **Health Check**: http://127.0.0.1:8000/health

---

### 2. Frontend Terminal (Next.js + Tailwind SOC Dashboard)
```powershell
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\frontend
npm run dev
```
Or double-click `run_frontend.bat`.

- **Frontend Dashboard**: http://localhost:3000

---

### 3. Verification Commands
```powershell
# Run backend unit & API integration tests
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\backend
.\venv\Scripts\python.exe -m pytest -v

# Check Alembic migration state
.\venv\Scripts\python.exe -m alembic current

# Verify Next.js production build
cd C:\Users\home\Desktop\NetworkAnomalyPlatform\frontend
npm run build
```
