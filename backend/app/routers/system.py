# NetShield AI — System health and performance (Weeks 7 & 8: testing and deployment)
# Developed by Krish | SKK Projects
import json
import platform
import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends

from app.auth import get_current_user
from app.config import settings
from app.database import engine
from app.ml.predictor import predictor
from app.services.live_sensor import sensor_status

router = APIRouter(prefix="/api/system", tags=["System"])
BENCHMARK_PATH = settings.MODEL_DIR / "performance.json"

_started = time.time()
_lock = threading.Lock()
_timings: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))  # last 200 requests per endpoint


def record_timing(route: str, milliseconds: float) -> None:
    """Called by the timing middleware after every request."""
    with _lock:
        _timings[route].append(milliseconds)


def percentile(values, share: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(share * len(ordered)))], 1) if ordered else 0.0


@router.get("/performance")
def performance(_=Depends(get_current_user)):
    """Live API response times plus the saved result of `python -m app.benchmark`."""
    with _lock:
        snapshot = {route: list(values) for route, values in _timings.items()}
    everything = [v for values in snapshot.values() for v in values]
    return {
        "uptime_seconds": round(time.time() - _started),
        "environment": settings.ENVIRONMENT,
        "database": engine.dialect.name,
        "python": platform.python_version(),
        "model_loaded": predictor.ready,
        "live_sensor_running": sensor_status()["running"],
        "requests_measured": len(everything),
        "p50_ms": percentile(everything, 0.50),
        "p95_ms": percentile(everything, 0.95),
        "endpoints": sorted(
            ({"route": route, "requests": len(v), "p50_ms": percentile(v, 0.50), "p95_ms": percentile(v, 0.95)}
             for route, v in snapshot.items()), key=lambda e: -e["p95_ms"])[:10],
        "benchmark": json.loads(BENCHMARK_PATH.read_text()) if BENCHMARK_PATH.exists() else None,
    }
