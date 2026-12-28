import os
import sys

# Ensure backend and repo root directories are in sys.path
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
repo_root = os.path.dirname(backend_dir)
for p in (backend_dir, repo_root):
    if p not in sys.path:
        sys.path.insert(0, p)

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app import models  # noqa: F401
from app.database import Base, SessionLocal, engine
from app.routes import (
    alerts,
    analytics,
    audit,
    auth,
    dashboard,
    detection,
    incidents,
    models as ml_models_route,
    network,
    rbac,
    reports,
    roles,
    teams,
    users,
    ws,
)
from app.services.anomaly_service import sync_ml_metrics_to_db
from app.utils.rate_limit import limiter

# Create database tables
Base.metadata.create_all(bind=engine)


def ensure_default_roles() -> None:
    """Seed required NetShield AI roles without disturbing existing roles."""
    default_roles = {
        "Administrator": "Full platform access: manage users, roles, teams, incidents, and settings",
        "Security Analyst": "Monitor traffic, investigate threats, analyze anomalies, and manage alerts",
        "Team Lead": "Supervise assigned analysts and teams",
        "VIEWER": "Read-only dashboard access to view reports and security statistics",
    }
    db = SessionLocal()
    try:
        for role_name, description in default_roles.items():
            if not db.query(models.Role).filter(models.Role.role_name == role_name).first():
                db.add(models.Role(role_name=role_name, description=description))
        db.commit()
        sync_ml_metrics_to_db(db)
    finally:
        db.close()


ensure_default_roles()

# Initialize FastAPI
app = FastAPI(
    title="NetShield AI — Network Anomaly Detection Platform",
    description="AI-Powered Network Anomaly Detection & Predictive Intrusion Monitoring Platform",
    version="2.0.0",
)

cors_origins_env = os.getenv("CORS_ORIGINS", "")
default_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "https://netshield-ai-kappa.vercel.app",
    "https://netshield-ai-yasaswi6.vercel.app",
]
extra_origins = [o.strip() for o in cors_origins_env.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(dict.fromkeys(default_origins + extra_origins)),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Legacy Module 1 routes (backward compatibility)
app.include_router(rbac.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(teams.router)
app.include_router(audit.router)
app.include_router(roles.router)
app.include_router(dashboard.router)

# NetShield AI /api routes
app.include_router(auth.router, prefix="/api")
app.include_router(users.router, prefix="/api")
app.include_router(teams.router, prefix="/api")
app.include_router(audit.router, prefix="/api")
app.include_router(roles.router, prefix="/api")
app.include_router(dashboard.router, prefix="/api")
app.include_router(rbac.router, prefix="/api")
app.include_router(network.router)
app.include_router(detection.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(analytics.router)
app.include_router(ml_models_route.router)
app.include_router(reports.router)
app.include_router(ws.router)


@app.get("/")
def home():
    return {
        "message": "NetShield AI Platform is running!",
        "modules": [
            "User Management",
            "Network Monitoring",
            "Anomaly Detection",
            "Intrusion Prediction",
            "Alerts & Incident Management",
            "Security Analytics & Reports",
            "AI Model Management",
        ],
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "database": "connected",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
