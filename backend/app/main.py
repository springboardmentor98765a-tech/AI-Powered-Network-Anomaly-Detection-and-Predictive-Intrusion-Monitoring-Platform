from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.db.init_db import init_db
from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.teams import router as teams_router
from app.api.audit import router as audit_router
from app.api.traffic import router as traffic_router
from app.api.anomaly import router as anomaly_router
from app.api.prediction import router as prediction_router
from app.api.alerts import router as alerts_router
from app.api.analytics import router as analytics_router
from app.api.ai_detection import router as ai_detection_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize database and seed baseline records
    init_db()
    yield
    # Shutdown logic if needed

app = FastAPI(
    title="NetShield AI API",
    description="Network Anomaly Detection & Threat Monitoring System API",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(users_router, prefix=settings.API_V1_STR)
app.include_router(teams_router, prefix=settings.API_V1_STR)
app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(traffic_router, prefix=settings.API_V1_STR)
app.include_router(anomaly_router, prefix=settings.API_V1_STR)
app.include_router(prediction_router, prefix=settings.API_V1_STR)
app.include_router(alerts_router, prefix=settings.API_V1_STR)
app.include_router(analytics_router, prefix=settings.API_V1_STR)
app.include_router(ai_detection_router, prefix=settings.API_V1_STR)

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "NetShield AI API",
        "version": "1.0.0"
    }
