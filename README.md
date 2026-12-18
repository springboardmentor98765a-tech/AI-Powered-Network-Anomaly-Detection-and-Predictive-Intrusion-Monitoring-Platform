# NetShield: Authentication and Access Control Module

Secure login and role-based access control (RBAC) module for an AI-powered
network anomaly detection and predictive intrusion monitoring platform.
Built as part of the Infosys Springboard internship.

## Features

- Login with email or username and password
- Google sign-in for accounts created by an administrator (no public registration)
- Passwords stored as bcrypt hashes, never as plain text
- JWT authentication with expiry
- Remember Me (7-day token) or session-only login
- Logout that revokes the token on the server
- Generic login error that never reveals whether the username or password was wrong
- Forgot Password: request recorded in the audit log, reset by an administrator
- Inactive accounts are blocked, even with an existing token
- Role-based access control: Administrator, Security Analyst, Team Lead
- User management: create, update, activate/deactivate, assign roles, reset password
- Profile page and self-service password change
- Team management with team members
- Audit log with filters (action, status, date range) and pagination

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React (Vite), React Router, Axios |
| Backend | FastAPI (Python), SQLAlchemy |
| Database | PostgreSQL |
| Auth | JWT (python-jose), bcrypt, Google Identity Services |

## Roles and permissions

| Role | Can do |
|---|---|
| Administrator | Manage users, roles, teams, view audit logs |
| Team Lead | View own teams, add or remove members in own teams, view audit logs |
| Security Analyst | View own profile and own teams |

## Database tables

users, roles, user_roles, teams, team_members, audit_logs, revoked_tokens

## Setup

### 1. Prerequisites
Python 3.10+, Node.js (LTS), PostgreSQL, Git

### 2. Database
Create an empty database named `network_security_db` in PostgreSQL.

### 3. Backend
```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
```
Copy `.env.example` to `.env` and fill in the values. Generate a secret key with:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```
Create the roles and the first administrator (edit the values inside `seed.py` first):
```bash
python seed.py
```
Start the API:
```bash
python -m uvicorn app.main:app --reload --reload-dir app
```
API docs: http://127.0.0.1:8000/docs

### 4. Frontend
```bash
cd frontend
npm install
```
Copy `.env.example` to `.env` and add your Google Client ID (optional, only for Google sign-in).
```bash
npm run dev
```
App: http://localhost:5173

### 5. Google sign-in (optional)
Create an OAuth Client ID (Web application) in Google Cloud Console with the authorized
JavaScript origin `http://localhost:5173`. Put the same Client ID in `backend/.env`
(`GOOGLE_CLIENT_ID`) and `frontend/.env` (`VITE_GOOGLE_CLIENT_ID`). Only users already
created by an administrator can sign in with Google.

## Security design

- bcrypt with a random salt for every password
- JWT contains user id, roles, expiry and a unique token id (jti)
- On logout, the jti is stored in `revoked_tokens` and rejected afterwards
- Every request re-checks that the account is still active
- Google ID tokens are verified (signature, audience, expiry) on the server
- Role checks are enforced in the backend (401 not logged in, 403 not allowed)
- Input validation with Pydantic (email format, password strength, length limits)
- Login failures take similar time for unknown users and wrong passwords
- Audit logs record successful and failed logins, and are read-only through the API
- CORS allows only the frontend address

## API overview

| Area | Endpoints |
|---|---|
| Auth | POST /auth/login, /auth/google, /auth/forgot-password, /auth/logout, GET /auth/me |
| Users | /users (create, list, view, update, activate, deactivate, roles, reset-password), PUT /users/me/password |
| Roles | GET /roles, GET /roles/permissions |
| Teams | /teams, /teams/{id}/members |
| Audit | GET /audit-logs |

## Possible future improvements

- Refresh tokens and login attempt lockout
- Password reset by email
- Team leads able to search users by name
- Pending password-reset notifications for administrators