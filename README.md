# NetShield – AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform

NetShield is a modular network-security platform that combines network packet monitoring, traffic analytics, anomaly analysis, machine-learning-based intrusion prediction, and security alert/incident workflows. The application uses a React frontend and a FastAPI backend backed by PostgreSQL through SQLAlchemy.

> **Implementation note:** This README is based on the source files supplied in `NetShield_Final_Source.zip`. It describes the features and routes visible in that source snapshot. Runtime behavior still depends on environment configuration, database contents, network-capture permissions, and the separately supplied trained model artifact.

---

## 📑 Table of Contents

- [Project Overview](#-project-overview)
- [Key Features](#-key-features)
- [Screenshots](#-screenshots)
- [Tech Stack](#-tech-stack)
- [System Architecture](#-system-architecture)
- [Module 1 – Authentication and Administration](#-module-1--authentication-and-administration)
- [Module 2 – Network Monitoring](#-module-2--network-monitoring)
- [Module 3 – Anomaly Detection](#-module-3--anomaly-detection)
- [Module 4 – Intrusion Prediction](#-module-4--intrusion-prediction)
- [Module 5 – Alert and Incident Management](#-module-5--alert-and-incident-management)
- [Authentication Flow](#-authentication-flow)
- [Role-Based Access Control](#-role-based-access-control)
- [Database Design](#-database-design)
- [Machine Learning Workflow](#-machine-learning-workflow)
- [Security Design](#-security-design)
- [API Reference](#-api-reference)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Configuration](#-configuration)
- [Testing Checklist](#-testing-checklist)
- [Design Decisions](#-design-decisions)
- [Known Requirements and Limitations](#-known-requirements-and-limitations)
- [Roadmap](#-roadmap)
- [Author](#-author)

---

## 🎯 Project Overview

Network environments generate large volumes of traffic that are difficult to inspect manually. NetShield is designed to help administrators and security analysts collect network traffic, inspect communication patterns, identify unusual activity, estimate intrusion probability, and manage detected security events.

The platform is organized into five functional modules:

1. Authentication, user and platform administration.
2. Network packet collection and traffic analysis.
3. Network anomaly and suspicious-activity analysis.
4. ML-backed intrusion prediction and risk scoring.
5. Security alerts, incident assignments, investigation activity, notifications and reporting.

## ✨ Key Features

### Module 1 – Authentication and Administration

- Email/username and password login.
- Google sign-in endpoint for administrator-created accounts.
- JWT-based authentication.
- Password hashing and verification.
- Token revocation on logout.
- Current-user profile endpoint.
- User creation, listing, updating and account status management.
- Role assignment and permissions.
- Team creation and team membership management.
- Audit-log viewing.
- Self-service password change.

### Module 2 – Network Monitoring

- Network interface discovery.
- Start and stop packet capture.
- Capture session management.
- TShark-based packet capture integration.
- Packet parsing and protocol identification.
- Packet persistence using a batch writer.
- Session summaries and traffic analytics.
- Protocol distribution.
- Traffic timeline.
- Flow summaries.
- Network indicators and packet search.
- Monitoring health information.
- Configurable packet-retention period.

### Module 3 – Anomaly Detection

- Network behavior analysis.
- Traffic statistics by source IP and protocol.
- Identification of newly observed IP addresses.
- Suspicious activity analysis, including port-sweep and host-fanout findings where supported by the analysis logic.
- Access-denial activity review.
- Pattern analysis and daily statistics harvesting.
- Anomaly classification.
- Finding/report submission and review decisions.
- Team-aware report access.

> A newly observed IP is treated as a first sighting, not automatically as proof of an attack. Access-denial events represent authorization denials in the application and should not be interpreted as network intrusion detections.

### Module 4 – Intrusion Prediction

- Live flow construction from captured packets.
- Feature preparation using the project's live feature specification.
- Loading a trained model bundle from `models/intrusion_model.joblib`.
- Binary prediction: `Benign` or `Attack`.
- Attack probability calculation.
- Configurable model threshold stored in the model bundle.
- Risk score derived from attack probability.
- Risk-level assignment for displayed predictions.
- Results sorted by attack probability.
- Prediction API includes packet/flow counts and model information.

### Module 5 – Alert and Incident Management

- Alert generation from recent captured traffic and prediction results.
- Risk-based alert severity.
- Alert listing, detail and summary endpoints.
- Conversion/linking of alerts to incidents.
- Incident assignment and assignee listing.
- Analyst-assigned incident view.
- Incident status updates.
- Incident comments.
- Incident activity history.
- In-app notification listing, unread count and read-state updates.
- Notification broadcast/test endpoints.
- SLA escalation service and periodic escalation worker.
- Security reporting endpoints.

**Notification implementation note:** The supplied source snapshot also contains `email_service.py` and SMTP-related configuration fields. The project owner previously specified an in-app-only notification direction. Review/remove the email implementation and its settings before claiming that the repository is entirely email-free.

---

## 🖼️ Screenshots

Add current screenshots to `docs/screenshots/` and update the paths below.

| Screen | Preview |
|---|---|
| Login | `docs/screenshots/login.png` |
| Main Dashboard | `docs/screenshots/dashboard.png` |
| Network Monitoring | `docs/screenshots/network-monitoring.png` |
| Anomaly Detection | `docs/screenshots/anomaly-detection.png` |
| Intrusion Prediction | `docs/screenshots/intrusion-prediction.png` |
| Security Alerts | `docs/screenshots/security-alerts.png` |
| Incident Management | `docs/screenshots/incident-management.png` |
| User Management | `docs/screenshots/user-management.png` |
| Audit Logging | `docs/screenshots/audit-logging.png` |

Example:

```md
![NetShield Dashboard](docs/screenshots/dashboard.png)
```

---

## 🧰 Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | React 19, Vite | User interface |
| Routing | React Router 7 | Client-side navigation |
| API client | Axios | HTTP requests |
| Charts | Chart.js 4, react-chartjs-2 | Dashboard and analytics charts |
| Backend | FastAPI | REST API |
| ORM | SQLAlchemy 2 | Database access |
| Database | PostgreSQL | Application, monitoring and security records |
| Authentication | JWT (`python-jose`) | Signed access tokens |
| Password security | bcrypt | Password hashing and verification |
| Validation | Pydantic 2 | Request and response validation |
| Network capture | TShark | Packet capture and interface discovery |
| System metrics | psutil | Host/system health information |
| Reporting | ReportLab | PDF report generation support |
| Google authentication | google-auth | Google ID-token verification support |

The exact installed versions are defined in `backend/requirements.txt` and `frontend/package.json`.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    U[Administrator / Analyst / Team Lead]
    FE[React + Vite Frontend]
    API[FastAPI REST API]
    AUTH[Authentication and RBAC]
    MON[Network Monitoring Services]
    AN[Anomaly Analysis Services]
    ML[Intrusion Prediction Service]
    ALERT[Alert and Incident Services]
    DB[(PostgreSQL)]
    TS[TShark / Network Interfaces]
    MODEL[Trained Model Bundle]

    U --> FE
    FE -->|Axios requests + JWT| API
    API --> AUTH
    API --> MON
    API --> AN
    API --> ML
    API --> ALERT
    MON --> TS
    MON --> DB
    AN --> DB
    ML --> MODEL
    ML --> DB
    ALERT --> DB
    AUTH --> DB
```

### Backend processing layers

```text
HTTP Request
    ↓
FastAPI Router
    ↓
Authentication / Role Dependencies
    ↓
Service Layer
    ↓
SQLAlchemy Models and Database
    ↓
Validated JSON Response
```

The backend registers routers for authentication, users, roles, teams, audit logs, monitoring, anomaly detection, prediction, alerts and security reports.

---

## 🔐 Module 1 – Authentication and Administration

### Authentication

- `POST /auth/login` – authenticate using configured login credentials.
- `POST /auth/google` – Google ID-token sign-in.
- `POST /auth/forgot-password` – record a password-reset request.
- `POST /auth/logout` – revoke the current token.
- `GET /auth/me` – return the authenticated user's profile.

### User administration

- Create and list users.
- Search and filter users.
- Retrieve and update user records.
- Activate and deactivate accounts.
- Assign roles.
- Reset user passwords.
- Change the current user's password.

### Teams, roles and audit

- Role listing and permission information.
- Team creation and listing.
- Add and remove team members.
- Restrict team-lead membership management to teams they belong to.
- View audit events with supported filters.

---

## 📡 Module 2 – Network Monitoring

The network-monitoring backend is organized into packet capture, parsing, persistence, session management and analytics services.

### Main capabilities

1. Discover available network interfaces.
2. Start a capture session on a selected interface.
3. Stop the active capture session.
4. Parse captured packets and extract metadata.
5. Store packet records through a batch-writing service.
6. Inspect traffic summaries and protocol statistics.
7. Explore traffic timelines and flow summaries.
8. Search packets using IP, protocol, port, direction and time filters.
9. Review monitoring service health.

### Monitoring API routes

| Method | Endpoint | Description |
|---|---|---|
| GET | `/monitoring/interfaces` | Discover capture interfaces |
| POST | `/monitoring/start` | Start packet capture |
| POST | `/monitoring/stop` | Stop packet capture |
| GET | `/monitoring/status` | Current capture status |
| GET | `/monitoring/health` | Monitoring/system health |
| GET | `/monitoring/sessions` | Recent capture sessions |
| GET | `/monitoring/sessions/{session_id}/summary` | Session summary |
| GET | `/monitoring/sessions/{session_id}/protocols` | Protocol statistics |
| GET | `/monitoring/sessions/{session_id}/timeline` | Traffic timeline |
| GET | `/monitoring/sessions/{session_id}/flows` | Flow summary |
| GET | `/monitoring/sessions/{session_id}/indicators` | Network indicators |
| GET | `/monitoring/sessions/{session_id}/packets` | Search captured packets |

Packet capture may require TShark installation, suitable interface permissions and operating-system-specific capture drivers.

---

## 🧠 Module 3 – Anomaly Detection

The anomaly module analyzes captured network metadata and produces behavior summaries, suspicious findings, pattern statistics and classifications.

### Submodules

| Submodule | Purpose |
|---|---|
| Network Behavior Analysis | Analyze traffic volume, source IP activity and protocol behavior |
| Suspicious Activity Detection | Review suspicious findings such as port sweeps, host fan-outs, new IPs and access denials |
| Pattern Recognition | Analyze recurring network activity patterns and historical statistics |
| Anomaly Classification | Classify findings using the implemented classification rules |

### Anomaly API routes

| Method | Endpoint | Description |
|---|---|---|
| GET | `/anomaly/overview` | Anomaly overview metrics |
| GET | `/anomaly/behavior` | Network behavior analysis |
| GET | `/anomaly/suspicious` | Suspicious activity summary |
| GET | `/anomaly/patterns` | Pattern analysis |
| GET | `/anomaly/classification` | Finding classification |
| GET | `/anomaly/teams` | Teams available for reporting |
| POST | `/anomaly/reports` | Submit a finding report |
| GET | `/anomaly/reports` | List reports |
| POST | `/anomaly/reports/{report_id}/decision` | Record a report decision |

The anomaly router applies role-based access to viewing, reporting and decision actions.

---

## 🤖 Module 4 – Intrusion Prediction

The prediction module builds network flows from captured packets, extracts the expected feature set and evaluates each flow using the trained model bundle.

### Prediction workflow

```mermaid
flowchart TD
    A[Captured Packets] --> B[Build Live Flows]
    B --> C[Extract Model Features]
    C --> D[Load Trained Model Bundle]
    D --> E[Predict Attack Probability]
    E --> F{Probability >= Model Threshold?}
    F -->|Yes| G[Attack]
    F -->|No| H[Benign]
    G --> I[Calculate Risk Score and Level]
    H --> I
    I --> J[Return Prediction Results]
```

### Prediction output

The live prediction response includes:

- Source IP.
- Destination IP.
- Transport protocol.
- Packet count.
- Prediction (`Attack` or `Benign`).
- Attack probability.
- Risk score.
- Risk level.
- Model threshold.
- Model name.

### Prediction API

| Method | Endpoint | Description |
|---|---|---|
| GET | `/prediction/flows` | Generate predictions for recently captured flows |

Query parameters include `hours` and `limit`.

**Important model dependency:** The prediction service expects a trained model bundle at:

```text
backend/models/intrusion_model.joblib
```

The supplied ZIP does not contain this model artifact. Obtain the authorized trained model file and place it at the expected location before using live prediction. Do not commit a large or restricted dataset/model artifact unless repository policy permits it.

The prediction response also documents that packet-size features use stored frame lengths as approximations of CICFlowMeter packet lengths. This should be considered when interpreting model results.

---

## 🚨 Module 5 – Alert and Incident Management

Module 5 connects prediction results with an operational alert and incident workflow.

### Alert management

- Generate alerts from recent captured packets and predicted flows.
- Apply an alert threshold and risk-based severity.
- List alerts and retrieve individual alert details.
- View alert summary statistics.
- Link an alert to an incident.
- Update alert status.

### Incident management

- List incidents.
- List incidents assigned to the current analyst.
- Retrieve available assignees.
- Assign incidents.
- Update incident fields/status.
- Add and retrieve incident comments.
- Retrieve incident activity history.

### In-app notifications

- Retrieve notifications.
- Retrieve unread notification count.
- Mark a notification as read.
- Mark all notifications as read.
- Notification broadcast and test endpoints.

### SLA and escalation

The backend includes an escalation service. The application startup code launches a background worker that checks for overdue incident escalations periodically.

### Alert and incident API routes

| Method | Endpoint | Description |
|---|---|---|
| POST | `/alerts/generate` | Generate alerts from captured traffic |
| GET | `/alerts/summary` | Alert summary |
| GET | `/alerts/incidents` | List incidents |
| GET | `/alerts/incidents/my-assigned` | Current analyst's assigned incidents |
| GET | `/alerts/assignees` | List eligible assignees |
| POST | `/alerts/incidents/{incident_id}/assign` | Assign an incident |
| PATCH | `/alerts/incidents/{incident_id}` | Update an incident |
| POST | `/alerts/incidents/{incident_id}/comments` | Add an incident comment |
| GET | `/alerts/incidents/{incident_id}/comments` | List incident comments |
| GET | `/alerts/incidents/{incident_id}/activity` | Retrieve incident activity |
| POST | `/alerts/{alert_id}/incident` | Create/link an incident for an alert |
| PATCH | `/alerts/{alert_id}/status` | Update alert status |
| GET | `/alerts/` | List alerts |
| GET | `/alerts/{alert_id}` | Retrieve alert details |
| GET | `/alerts/notifications` | List in-app notifications |
| GET | `/alerts/notifications/unread-count` | Unread notification count |
| PATCH | `/alerts/notifications/{notification_id}/read` | Mark one notification read |
| PATCH | `/alerts/notifications/read-all` | Mark all notifications read |

The router also contains notification test and broadcast endpoints. Use the interactive API documentation to inspect their request schemas and access requirements.

---

## 🔄 Authentication Flow

```mermaid
sequenceDiagram
    actor User
    participant UI as React Frontend
    participant API as FastAPI
    participant DB as PostgreSQL

    User->>UI: Submit login credentials
    UI->>API: POST /auth/login
    API->>DB: Find and validate account
    DB-->>API: Account record
    API-->>UI: Access token and user details
    UI->>UI: Store token according to app behavior
    UI->>API: Protected request with Bearer token
    API->>DB: Validate account and token revocation
    API-->>UI: Authorized response
    User->>UI: Logout
    UI->>API: POST /auth/logout
    API->>DB: Record token revocation
    API-->>UI: Logout response
```

---

## 👥 Role-Based Access Control

The application defines three primary roles:

- **Administrator**
- **Security Analyst**
- **Team Lead**

The backend uses role dependencies on protected routes. The frontend also uses protected routes and role-aware navigation.

| Capability | Administrator | Security Analyst | Team Lead |
|---|---:|---:|---:|
| Access authenticated dashboard | Yes | Yes | Yes |
| User administration | Yes | No | No |
| Role administration | Yes | No | No |
| Create teams | Yes | No | No |
| View teams | All teams | Own teams | Own teams |
| Manage own team's membership | Yes | No | Yes |
| View audit logs | Yes | No | Yes |
| View network monitoring | Yes | Yes | Yes |
| Start/stop packet capture | Yes | Yes | No |
| View anomaly findings | Yes | Yes | Yes |
| Submit anomaly reports | Yes | Yes | No |
| Decide anomaly reports | Yes | No | Yes |
| View intrusion predictions | Yes | Yes | Yes |
| Access alert/incident workflows | Subject to endpoint permissions | Subject to endpoint permissions | Subject to endpoint permissions |

> The table summarizes permissions visible in the supplied router dependencies and should be checked against the latest application behavior before release. Frontend menu visibility is not a replacement for backend authorization.

---

## 🗄️ Database Design

The source registers database models for the core platform, network monitoring, anomaly detection and alert/incident management.

### Core platform entities

- Users
- Roles
- Teams
- User-role associations
- Team membership associations
- Audit logs
- Revoked tokens

### Network monitoring entities

The monitoring model module defines persistence for capture sessions and captured packet records used by the monitoring and prediction services.

### Anomaly entities

The anomaly model module contains persistence used by anomaly findings, reports and supporting analysis services.

### Alert and incident entities

The alert model module contains alert, incident, notification and supporting incident-workflow records.

### Conceptual relationship diagram

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : assigned
    ROLES ||--o{ USER_ROLES : contains
    USERS }o--o{ TEAMS : belongs_to
    USERS ||--o{ AUDIT_LOGS : performs
    USERS ||--o{ INCIDENTS : assigned_to
    ALERTS ||--o| INCIDENTS : linked_to
    USERS ||--o{ SECURITY_NOTIFICATIONS : receives
    ALERTS ||--o{ SECURITY_NOTIFICATIONS : relates_to
    INCIDENTS ||--o{ INCIDENT_COMMENTS : contains
    INCIDENTS ||--o{ INCIDENT_ACTIVITY : records
```

This is a conceptual view of the relationships represented by the application. Refer to the SQLAlchemy model files for exact columns, constraints and foreign-key behavior.

---

## 🛡️ Security Design

| Area | Implementation visible in source |
|---|---|
| Authentication | JWT-based login and protected endpoints |
| Password handling | bcrypt hash and verification helpers |
| Token logout | Revoked-token persistence |
| Authorization | Backend role dependencies |
| Input validation | Pydantic request models and field constraints |
| Database access | SQLAlchemy ORM |
| Auditability | Audit helper and audit-log router |
| Monitoring control | Role-restricted start/stop operations |
| Incident accountability | Incident comments and activity records |
| Configuration | Environment-based settings |

Keep `.env` files, database passwords, JWT secrets, Google credentials and other private keys out of version control.

---

## 📡 API Reference

FastAPI provides interactive API documentation when the backend is running:

- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI schema: `http://127.0.0.1:8000/openapi.json`

### Core platform endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/auth/login` | Login |
| POST | `/auth/google` | Google sign-in |
| POST | `/auth/forgot-password` | Record password-reset request |
| POST | `/auth/logout` | Revoke current token |
| GET | `/auth/me` | Current user |
| POST | `/users` | Create user |
| GET | `/users` | List/search users |
| GET | `/users/{user_id}` | Retrieve user |
| PUT | `/users/{user_id}` | Update user |
| PUT | `/users/me/password` | Change own password |
| GET | `/roles` | List roles |
| GET | `/roles/permissions` | Permission information |
| POST | `/teams` | Create team |
| GET | `/teams` | List visible teams |
| GET | `/teams/{team_id}/members` | List team members |
| POST | `/teams/{team_id}/members` | Add team member |
| DELETE | `/teams/{team_id}/members/{user_id}` | Remove team member |
| GET | `/audit-logs` | View audit records |

See the module sections above for monitoring, anomaly, prediction and alert/incident endpoints.

---

## 📂 Project Structure

```text
NetShield/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── dependencies.py
│   │   ├── models.py
│   │   ├── schemas.py
│   │   ├── security.py
│   │   ├── permissions.py
│   │   ├── audit.py
│   │   ├── alerts/
│   │   ├── anomaly/
│   │   ├── monitoring/
│   │   ├── prediction/
│   │   └── routers/
│   ├── requirements.txt
│   └── models/
│       └── intrusion_model.joblib  # required trained model artifact
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── assets/
│   │   ├── components/
│   │   ├── context/
│   │   └── pages/
│   │       ├── anomaly/
│   │       └── monitoring/
│   ├── index.html
│   └── package.json
├── .gitignore
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites

- Python version compatible with the backend dependencies.
- Node.js compatible with the installed Vite version.
- PostgreSQL.
- Git.
- TShark/Wireshark command-line tools for packet capture.
- Suitable permissions to capture traffic on the selected network interface.
- Trained model bundle for Module 4 prediction.

### 1. Clone the repository

```bash
git clone -b Akanksha-Mothukuri https://github.com/springboardmentor98765a-tech/AI-Powered-Network-Anomaly-Detection-and-Predictive-Intrusion-Monitoring-Platform.git
cd AI-Powered-Network-Anomaly-Detection-and-Predictive-Intrusion-Monitoring-Platform
```

### 2. Create the PostgreSQL database

Create a database, for example:

```sql
CREATE DATABASE network_security_db;
```

### 3. Configure the backend

```bash
cd backend
python -m venv .venv
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create `backend/.env` using the settings required by `app/config.py`:

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/network_security_db
SECRET_KEY=REPLACE_WITH_A_RANDOM_SECRET
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30
GOOGLE_CLIENT_ID=

TSHARK_PATH=
MONITOR_ALLOWED_INTERFACES=
MONITOR_RETENTION_HOURS=24
```

Generate a random secret key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Do not commit `.env`.

The supplied `main.py` calls SQLAlchemy `create_all()` during application import. Initialize the first administrator and roles using the project's approved seed/bootstrap procedure if one is available in your working copy.

Start the backend from the `backend` directory:

```bash
python -m uvicorn app.main:app --reload
```

Backend URL: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 4. Configure the frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Frontend URL: `http://localhost:5173`

Keep the backend and frontend terminals running.

### 5. Configure network capture

Install TShark and configure `TSHARK_PATH` if it is not available through the system PATH. Select an available interface in the Network Monitoring page. Capture may require administrator/root privileges or an installed capture driver.

### 6. Configure the trained model

Place the authorized model bundle at:

```text
backend/models/intrusion_model.joblib
```

The bundle must contain the keys expected by `app/prediction/model_service.py`:

- `model`
- `model_name`
- `features`
- `threshold`
- `classes`

The feature list must match the live feature specification. The model must support `predict_proba`.

---

## ⚙️ Configuration

Settings are loaded through Pydantic Settings from the backend `.env` file.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection URL |
| `SECRET_KEY` | JWT signing secret |
| `ALGORITHM` | JWT signing algorithm |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Default access-token lifetime |
| `GOOGLE_CLIENT_ID` | Google sign-in client ID |
| `TSHARK_PATH` | TShark executable path |
| `MONITOR_ALLOWED_INTERFACES` | Optional capture-interface allowlist |
| `MONITOR_RETENTION_HOURS` | Packet retention period |

The supplied source snapshot also contains SMTP/email configuration fields. Decide whether to remove those settings and `email_service.py` if the intended release is strictly in-app notifications only.

---

## ✅ Testing Checklist

Use this checklist during local verification. Mark an item complete only after testing it in the running application.

### Module 1 – Authentication and Administration

- [ ] Login with valid credentials.
- [ ] Invalid credentials are rejected.
- [ ] Protected routes require authentication.
- [ ] Logout revokes the current token.
- [ ] Current-user profile loads.
- [ ] Administrator can create and manage users.
- [ ] Role restrictions are enforced by the backend.
- [ ] Team membership permissions are enforced.
- [ ] Audit records are visible to permitted roles.

### Module 2 – Network Monitoring

- [ ] Network interfaces load.
- [ ] Capture starts on a permitted interface.
- [ ] Capture status updates.
- [ ] Capture stops successfully.
- [ ] Captured packets are persisted.
- [ ] Session summary loads.
- [ ] Protocol statistics load.
- [ ] Traffic timeline loads.
- [ ] Packet search filters work.
- [ ] Monitoring health endpoint responds.

### Module 3 – Anomaly Detection

- [ ] Anomaly overview loads.
- [ ] Network behavior analysis returns data.
- [ ] Suspicious activity endpoint returns findings.
- [ ] Pattern analysis returns results when history exists.
- [ ] Classification endpoint returns results.
- [ ] Report submission and decision permissions work.

### Module 4 – Intrusion Prediction

- [ ] Model artifact is present.
- [ ] Model feature names match live feature generation.
- [ ] Prediction endpoint processes captured packets.
- [ ] Attack probability is returned.
- [ ] Risk score and level are returned.
- [ ] Empty packet windows return a clear response.
- [ ] Missing model produces a handled service-unavailable response.

### Module 5 – Alert and Incident Management

- [ ] Alert generation works with captured traffic.
- [ ] Alert summary loads.
- [ ] Alert details load.
- [ ] Alert can be linked to an incident.
- [ ] Incident assignment works.
- [ ] Analyst can view assigned incidents.
- [ ] Incident comments are saved and retrieved.
- [ ] Incident activity history loads.
- [ ] In-app notifications and unread count work.
- [ ] SLA escalation behavior is verified.
- [ ] Security reports load and export as expected.

---

## 🧠 Design Decisions

| Decision | Reason |
|---|---|
| FastAPI backend | Typed REST API and automatic OpenAPI documentation |
| SQLAlchemy ORM | Structured database models and query layer |
| PostgreSQL | Persistent relational storage |
| React and Vite | Component-based frontend and development workflow |
| Separate monitoring services | Keeps capture, parsing, analytics and persistence responsibilities organized |
| Separate anomaly services | Allows behavior, classification, patterns and reporting to evolve independently |
| Model bundle validation | Prevents prediction when feature order or required model metadata is incompatible |
| Backend role checks | Prevents access-control enforcement from depending only on frontend visibility |
| Incident activity records | Provides an operational history for investigation and review |

---

## 🗺️ Roadmap

Potential improvements to consider after validating the current implementation:

- [ ] Add automated backend tests with pytest.
- [ ] Add frontend component and route tests.
- [ ] Add database migrations with Alembic.
- [ ] Add model evaluation reports and version tracking.
- [ ] Add explicit model-drift and prediction-quality monitoring.
- [ ] Improve historical trend aggregation for dashboards.
- [ ] Add evidence-file upload, integrity hashing and controlled access if not already present.
- [ ] Add configurable incident SLA policies and escalation rules.
- [ ] Complete the in-app-only notification cleanup if email is not part of the release.
- [ ] Add deployment configuration and production hardening.
- [ ] Add screenshots and a short project demonstration video.

---

## 👩‍💻 Author

**Akanksha Mothukuri**

- GitHub: [m-akanksha49](https://github.com/m-akanksha49)
- LinkedIn: [Akanksha Mothukuri](https://linkedin.com/in/akanksha-mothukuri49)
- Portfolio: [Akanksha Portfolio](https://akanksha-showcase-creator.lovable.app)

---

**NetShield – AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform**
