from contextlib import asynccontextmanager
from threading import Event, Thread

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings

from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.roles import router as roles_router
from app.api.teams import router as teams_router
from app.api.audit import router as audit_router
from app.api.network import router as network_router
from app.api.anomaly import router as anomaly_router
from app.api.intrusion_prediction import router as intrusion_prediction_router
from app.api.alerts import router as alerts_router
from app.api.analytics import router as analytics_router
from app.api.ai_detection import router as ai_detection_router
from app.services.alert_management import worker_loop


@asynccontextmanager
async def lifespan(app: FastAPI):
    stop_event = Event()
    worker = Thread(target=worker_loop, args=(stop_event,), name="netshield-alert-worker", daemon=True)
    worker.start()
    app.state.alert_worker = worker
    yield
    stop_event.set()
    worker.join(timeout=5)


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-Powered Network Anomaly Detection and Threat Monitoring Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = f"/api/{settings.API_VERSION}"

app.include_router(auth_router, prefix=API_PREFIX)
app.include_router(users_router, prefix=API_PREFIX)
app.include_router(roles_router, prefix=API_PREFIX)
app.include_router(teams_router, prefix=API_PREFIX)
app.include_router(audit_router, prefix=API_PREFIX)
app.include_router(network_router, prefix=API_PREFIX)
app.include_router(anomaly_router, prefix=API_PREFIX)
app.include_router(intrusion_prediction_router, prefix=API_PREFIX)
app.include_router(alerts_router, prefix=API_PREFIX)
app.include_router(analytics_router, prefix=API_PREFIX)
app.include_router(ai_detection_router, prefix=API_PREFIX)


@app.get("/")
def root():
    return {
        "message": "Welcome to NetShield AI",
        "status": "running",
    }


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "service": "NetShield AI Backend",
    }
