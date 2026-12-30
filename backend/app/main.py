# NetShield AI — FastAPI application entry point
# Developed by Krish | SKK Projects
"""
Start locally (from the backend folder):
    uvicorn app.main:app --reload
Then open http://localhost:8000/docs to see and test every API.
"""
import asyncio
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import Base, engine, migrate_missing_columns
from app.ml.predictor import predictor
from app.routers import alerts, analytics, auth, detection, system, traffic, users
from app.create_admin import bootstrap_admin_from_environment, has_admin
from app.services.live_sensor import start_live_sensor, stop_live_sensor


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ---- runs once when the server starts
    Base.metadata.create_all(bind=engine)
    migrate_missing_columns()  # upgrade older databases in place
    if not has_admin():
        action = bootstrap_admin_from_environment()
        if action:
            print(f"[startup] Bootstrap administrator {action} successfully.")
        else:
            print("[startup] No administrator yet. Create one: python -m app.create_admin --username NAME --email EMAIL")
    await asyncio.to_thread(predictor.load)  # load (or first-time train) the AI models
    if settings.LIVE_SENSOR_ENABLED:
        try:
            await start_live_sensor(app)
        except RuntimeError as exc:
            print(f"[sensor] live tshark collector not started: {exc}")
    yield
    # ---- runs once when the server stops
    await stop_live_sensor(app)


app = FastAPI(
    title="NetShield AI",
    description="Network Anomaly Detection & Threat Monitoring System — Developed by Krish | SKK Projects",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS configuration
allowed_origins = list(settings.CORS_ORIGINS or [])

local_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

for origin in local_origins:
    if origin not in allowed_origins:
        allowed_origins.append(origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    """API-gateway style logging: measures how long every request takes."""
    start = time.perf_counter()
    response = await call_next(request)
    elapsed = (time.perf_counter() - start) * 1000
    response.headers["X-Process-Time-ms"] = f"{elapsed:.1f}"
    route = request.scope.get("route")  # the template, e.g. /api/alerts/{alert_id}
    if route is not None:
        system.record_timing(f"{request.method} {route.path}", elapsed)
    return response


for r in (auth.router, users.router, traffic.router, detection.router, alerts.router, analytics.router, system.router):
    app.include_router(r)


@app.get("/api/health", tags=["System"])
def health():
    return {"status": "ok", "model_loaded": predictor.ready}
