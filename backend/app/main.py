
from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.routes.auth import router as auth_router, limiter
from app.api.routes.users import router as users_router
from app.api.routes.audit import router as audit_router
from app.api.routes.teams import router as teams_router
from app.api.routes.team_members import router as team_members_router
from app.api.routes.network import router as network_router
from app.api.routes.anomaly import router as anomaly_router
from app.api.routes.module4 import router as module4_router
from app.api.routes.module7 import router as module7_router

from app.api.routes.alerts import (
    router as alerts_router,
    incident_router,
    notification_router,
)
from app.api.routes.analytics import router as analytics_router

from app.db.database import Base, engine
from app.models import (
    Alert,
    Incident,
    IncidentNote,
    Notification,
    NotificationPreference,
    IncidentEvent,
)

from app.core.dependencies import get_current_admin
from app.models.user import User

app = FastAPI(
    title="NetShield AI",
    description="Network Anomaly Detection and Predictive Intrusion Monitoring Platform",
    version="1.2.0",
)

app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5179",
        "http://127.0.0.1:5179",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {
        "message": "Welcome to NetShield AI",
        "module": "AI-Powered Network Security",
        "status": "Backend is running",
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "NetShield AI",
    }

# Existing application modules
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(audit_router)
app.include_router(teams_router)
app.include_router(team_members_router)
app.include_router(network_router)
app.include_router(anomaly_router)
app.include_router(module4_router)

# New Module 7 multiclass AI detection
app.include_router(module7_router)

# Module 5 - Alert and Incident Management
app.include_router(alerts_router)
app.include_router(incident_router)
app.include_router(notification_router)

# Module 6 - Security Analytics
app.include_router(analytics_router)

@app.on_event("startup")
def create_module5_tables():
    Base.metadata.create_all(bind=engine)

@app.get("/admin/test", tags=["Admin"])
def admin_test(
    current_user: User = Depends(get_current_admin),
):
    return {
        "message": "Admin access granted!",
        "admin_name": current_user.full_name,
        "admin_email": current_user.email,
        "role": "Admin",
    }