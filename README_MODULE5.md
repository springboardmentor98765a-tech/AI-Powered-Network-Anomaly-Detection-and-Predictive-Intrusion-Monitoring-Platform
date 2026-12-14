# NetShield AI — Module 5 Integration

This package is an additive integration against the source ZIP supplied for the current NetShield AI repository. It preserves the existing Modules 1–4 source and adds Module 5 alert and incident management.

## Included capabilities

- Persistent alerts, incidents, investigation notes, notification preferences and incident action history (SQLAlchemy tables).
- Severity classification: **Medium 0–49**, **High 50–74**, **Critical 75–100**.
- Alert correlation by category + source IP + destination IP. Repeated findings update the existing alert; the occurrence counter increments at most once per minute.
- Anomaly Detection findings are submitted to the alert engine automatically while the Admin/Analyst anomaly view refreshes.
- Smart initial assignment to the active Analyst with the lowest number of open assigned alerts. Admin can reassign from alert details.
- Alert acknowledge, escalate, status update, incident notes, resolution summary, and event history.
- Admin and Analyst in-app notifications, authenticated WebSocket updates, and 10-second polling fallback.
- Different sound tones for Medium/High/Critical after the user interacts with the alert workspace.
- Optional SMTP email for new High/Critical alerts assigned to an Analyst.
- Viewer can read alerts/incidents/notifications but cannot change them.

## Apply the package

1. Back up your current project folder or commit/stash your current work first.
2. Extract this ZIP into the root of your existing Git repository:
   `D:\Infosys Project\AI-Powered-Network-Anomaly-Detection-and-Predictive-Intrusion-Monitoring-Platform`
3. Allow the included `backend` and `frontend` folders to merge with the existing folders and replace the listed source files.
4. Do not copy any `.env`, virtual environment, `node_modules`, dataset, or model artifact from another location. This package does not contain secrets or model artifacts.
5. Start the backend. On startup, the app creates the new Module 5 tables using `Base.metadata.create_all`; existing tables are not altered.
6. Start the frontend as usual.

## Start commands (PowerShell)

Backend (from the `backend` folder; keep using your existing database and secret configuration):

```powershell
$env:DATABASE_URL = "postgresql+psycopg://YOUR_EXISTING_DB_USER:YOUR_EXISTING_DB_PASSWORD@localhost:5432/netshield_ai"
# Set SECRET_KEY to the same existing value used by your project; do not paste it into chat.
& "D:\Infosys Project\NetShield-AI-Module1\backend\venv\Scripts\python.exe" -m uvicorn app.main:app --reload
```

If you already set `DATABASE_URL` and `SECRET_KEY` in your terminal or `.env`, keep those existing settings instead of replacing them with the example above. Run the command from the `backend` folder.

Frontend (from the `frontend` folder):

```powershell
npm.cmd install
npm.cmd run build
npm.cmd run dev
```

## Optional email configuration

Email is sent only for newly created High/Critical alerts assigned to an Analyst. Configure these environment variables in the backend terminal before starting Uvicorn, or put them in the backend `.env` file:

```powershell
$env:SMTP_HOST = "smtp.your-provider.com"
$env:SMTP_PORT = "587"
$env:SMTP_USER = "your-smtp-user"
$env:SMTP_PASSWORD = "your-smtp-password"
$env:SMTP_FROM = "netshield-alerts@your-domain.com"
$env:SMTP_STARTTLS = "true"
```

Use a provider app password or SMTP credential. Never commit credentials. If SMTP is not configured, in-app alerts still work and no email is sent.

## Notification channel status

| Severity | In-app | Sound | Email | SMS / browser push |
|---|---|---|---|---|
| Critical | Immediate | Urgent tone | Immediate when SMTP configured | Not connected |
| High | Immediate | Medium tone | Immediate when SMTP configured | Not connected |
| Medium | Immediate | Subtle tone | Digest preference is stored, but a digest scheduler is not included | Not connected |

SMS and browser push are deliberately shown as unavailable rather than simulated. A real SMS provider and push subscription/service-worker setup are required before enabling those channels.

## Severity, workflow and permissions

- Medium: score 0–49.
- High: score 50–74.
- Critical: score 75–100. A correlated alert is escalated when its risk score rises into Critical.
- Workflow: New → Acknowledged → Under Investigation → Escalated → Resolved → Closed.
- Admin: view all alerts, assign/reassign analysts, escalate, update status and resolve incidents.
- Analyst: view assigned and unassigned alerts, acknowledge, investigate, add notes, escalate and resolve. Admin controls reassignment.
- Viewer: read-only.

Initial assignment uses the active Analyst with the lowest open-alert workload. If no active Analyst exists, the alert remains unassigned and is visible to Analysts.

## Test Module 5

1. Log in as Admin or Analyst.
2. Open **Alert Management → Create test alert**.
3. Submit the default score 58 alert; it should be High and create an incident.
4. Submit another alert with a different source IP and score 82; it should be Critical.
5. Open an alert, acknowledge it, add an investigation note, escalate it, and save a resolution.
6. Log in as Viewer and verify that the queue is visible but action controls are unavailable.
7. Open the Anomaly Detection page as Admin/Analyst. Findings are forwarded to the alert engine and correlated instead of producing a separate alert for every packet.

API documentation is available at `http://127.0.0.1:8000/docs` while the backend is running.

## Important implementation boundaries

- No automatic IP blocking or other destructive network action is performed.
- Response targets shown in the UI (Critical 15 min, High 1 hour, Medium 1 business day) are operational guidance, not an enforced SLA countdown.
- SMTP delivery depends on valid provider settings and network access. SMS and browser push are not implemented in this package.
- The included source was syntax-checked. A full backend test run and Vite production build could not be executed in the packaging environment because the uploaded ZIP did not include installed Python/Node dependencies; run the commands above in your existing project environment.
