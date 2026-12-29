
import logging
import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Register database models
from app import models  # noqa: F401
from app.alerts import db_models as _alert_models  # noqa: F401
from app.anomaly import db_models as _anomaly_models  # noqa: F401
from app.monitoring import db_models as _monitoring_models  # noqa: F401
from app.monitoring import agent_models as _agent_models  # noqa: F401

# Database configuration
from app.database import Base, SessionLocal, engine

# Existing maintenance services
from app.anomaly.denials import purge_old_denials
from app.anomaly.patterns import harvest_daily_stats
from app.monitoring.retention import purge_old_packets
from app.monitoring.session_manager import monitoring_manager
from app.alerts.escalation_service import process_sla_escalations

# Agent database migration
from app.monitoring.agent_migration import migrate_agent_device_column

# API routers
from app.routers import (
    alerts,
    anomaly,
    audit_logs,
    auth,
    monitoring,
    monitoring_agent,
    monitoring_devices,
    prediction,
    roles,
    teams,
    users,
    security_reports,
    ai_detection,
)

logger = logging.getLogger("netshield.maintenance")

# Create database tables that do not already exist
Base.metadata.create_all(bind=engine)

# Safely update existing capture_sessions table
migrate_agent_device_column()

MAINTENANCE_FIRST_DELAY = 30
MAINTENANCE_INTERVAL = 600
ESCALATION_FIRST_DELAY = 30
ESCALATION_INTERVAL = 60


def maintenance_loop(stop: threading.Event) -> None:
    """Existing housekeeping worker."""
    delay = MAINTENANCE_FIRST_DELAY

    while not stop.wait(delay):
        delay = MAINTENANCE_INTERVAL
        db = SessionLocal()

        try:
            harvest_daily_stats(db)
            purge_old_denials(db)
        except Exception:
            db.rollback()
            logger.exception(
                "Pattern harvest or denial cleanup failed"
            )
        finally:
            db.close()

        try:
            purge_old_packets()
        except Exception:
            logger.exception("Packet cleanup failed")


def escalation_loop(stop: threading.Event) -> None:
    """Check overdue incidents every minute and notify escalation recipients."""
    delay = ESCALATION_FIRST_DELAY

    while not stop.wait(delay):
        delay = ESCALATION_INTERVAL
        db = SessionLocal()

        try:
            count = process_sla_escalations(db)

            if count:
                logger.warning(
                    "Automatically escalated %s overdue incident(s)",
                    count,
                )

        except Exception:
            db.rollback()
            logger.exception("Automatic incident escalation failed")

        finally:
            db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        monitoring_manager.mark_interrupted_sessions()
    except Exception:
        logger.exception(
            "Could not mark interrupted sessions"
        )

    stop = threading.Event()

    maintenance_worker = threading.Thread(
        target=maintenance_loop,
        args=(stop,),
        name="maintenance",
        daemon=True,
    )

    escalation_worker = threading.Thread(
        target=escalation_loop,
        args=(stop,),
        name="sla-escalation",
        daemon=True,
    )

    maintenance_worker.start()
    escalation_worker.start()

    yield

    stop.set()

    maintenance_worker.join(timeout=5)
    escalation_worker.join(timeout=5)

    monitoring_manager.shutdown()


app = FastAPI(
    title="Network Security Platform API",
    lifespan=lifespan,
)


# React frontend CORS configuration
frontend_origins = os.getenv(
    "FRONTEND_URLS",
    "http://localhost:5173,http://127.0.0.1:5173"
)

allowed_origins = [
    origin.strip().rstrip("/")
    for origin in frontend_origins.split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Register API routers
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(roles.router)
app.include_router(teams.router)
app.include_router(audit_logs.router)
app.include_router(monitoring.router)
app.include_router(monitoring_agent.router)
app.include_router(monitoring_devices.router)
app.include_router(anomaly.router)
app.include_router(prediction.router)
app.include_router(ai_detection.router)
app.include_router(alerts.router)
app.include_router(security_reports.router)


@app.get("/")
def health_check():
    return {"status": "Backend is running"}
