# NetShield AI — Performance test (Weeks 7 & 8)
# Developed by Krish | SKK Projects
"""
Measures the numbers in the project's "Performance Metrics" list and saves them to
models/performance.json, where the "Testing & performance" page shows them:
  - traffic processing speed (flows per second)
  - alert generation latency (flow arrives -> alert saved in the database)
  - dashboard response time and concurrent users

Run from the backend folder:  python -m app.benchmark
It uses a temporary database and its own server, so your data is never touched.
"""
import asyncio
import json
import os
import platform
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from multiprocessing import get_context

# The helper processes import this file too; they reuse the folder of the main process
_TEMP = os.environ.get("NETSHIELD_BENCHMARK_DIR") or tempfile.mkdtemp(prefix="netshield-benchmark-")
os.environ.update({
    "NETSHIELD_BENCHMARK_DIR": _TEMP,
    "DATABASE_URL": f"sqlite:///{os.path.join(_TEMP, 'benchmark.db')}",
    "LIVE_SENSOR_ENABLED": "false", "ENVIRONMENT": "development",
    "SMTP_HOST": "", "SLACK_WEBHOOK_URL": "",  # never send real notifications
})

import httpx  # noqa: E402  (the settings above must be in place before the app is imported)

from app import models  # noqa: E402
from app.auth import hash_password  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.ml.features import ATTACK_CLASSES  # noqa: E402
from app.ml.predictor import predictor  # noqa: E402
from app.routers.system import BENCHMARK_PATH, percentile  # noqa: E402
from app.services.pipeline import process_flow, process_flows  # noqa: E402
from app.services.validation import labelled_flow  # noqa: E402

DASHBOARD_CALLS = ["/api/analytics/overview", "/api/analytics/timeline", "/api/analytics/attack-types",
                   "/api/alerts?limit=20", "/api/detection/forecast"]


def measure_pipeline(flows: int = 2_000) -> dict:
    Base.metadata.create_all(bind=engine)
    predictor.load(auto_train=False)
    attacks = [name for name in ATTACK_CLASSES if name != "BENIGN"]
    # About 80% normal traffic
    batch = [labelled_flow(random.choice(attacks) if random.random() < 0.2 else "BENIGN") for _ in range(flows)]
    predictor.predict_many(batch[:10])  # warm up

    start = time.perf_counter()
    predictor.predict_many(batch)
    ai_only = flows / (time.perf_counter() - start)

    db = SessionLocal()
    try:
        start = time.perf_counter()
        for i in range(0, flows, 200):
            process_flows(db, batch[i:i + 200], source="benchmark")
        full = flows / (time.perf_counter() - start)

        latencies = []
        while len(latencies) < 100:
            flow = labelled_flow("DDoS")
            start = time.perf_counter()
            row = process_flow(db, flow, source="benchmark")
            elapsed = (time.perf_counter() - start) * 1000
            if db.query(models.Alert.id).filter(models.Alert.flow_id == row.id).first():
                latencies.append(elapsed)
    finally:
        db.close()
    return {
        "flows_tested": flows, "ai_flows_per_second": round(ai_only), "pipeline_flows_per_second": round(full),
        "alert_latency_p50_ms": percentile(latencies, 0.5), "alert_latency_p95_ms": percentile(latencies, 0.95),
    }


def _load(job) -> tuple:
    """Runs in its own process: `users` people click through the dashboard at the same time."""
    base, headers, users, requests_per_user = job

    async def one_user(client):
        times, errors = [], 0
        for i in range(requests_per_user):
            start = time.perf_counter()
            errors += not (await client.get(DASHBOARD_CALLS[i % len(DASHBOARD_CALLS)])).is_success
            times.append((time.perf_counter() - start) * 1000)
        return times, errors

    async def everyone():
        async with httpx.AsyncClient(base_url=base, headers=headers, timeout=30, trust_env=False) as client:
            start = time.time()
            done = await asyncio.gather(*(one_user(client) for _ in range(users)))
            return [t for times, _ in done for t in times], sum(e for _, e in done), start, time.time()

    return asyncio.run(everyone())


def create_test_viewer() -> dict:
    """A throw-away account in the temporary database, with a random password."""
    login = {"username": "benchmark", "password": secrets.token_urlsafe(16)}
    db = SessionLocal()
    try:
        db.add(models.User(username=login["username"], email="benchmark@localhost", full_name="Benchmark",
                           role="viewer", hashed_password=hash_password(login["password"])))
        db.commit()
    finally:
        db.close()
    return login


def measure_api(users=(1, 10, 25, 50), requests_per_user: int = 20) -> list[dict]:
    credentials = create_test_viewer()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port),
                               "--log-level", "error"], env=os.environ.copy(), stdout=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(120):
            try:
                if httpx.get(f"{base}/api/health", timeout=2).is_success:
                    break
            except httpx.HTTPError:
                time.sleep(0.5)
        else:
            raise RuntimeError("The test server did not start")
        login = httpx.post(f"{base}/api/auth/login", json=credentials, timeout=10)
        login.raise_for_status()
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        results = []
        with ProcessPoolExecutor(4, mp_context=get_context("spawn")) as workers:
            list(workers.map(_load, [(base, headers, 1, 2)] * 8))  # start the processes before timing
            for count in users:
                # Users are shared between 4 processes, so the test program itself is not the slow part
                shares = [n for n in (count // 4 + (i < count % 4) for i in range(4)) if n]
                done = list(workers.map(_load, [(base, headers, n, requests_per_user) for n in shares]))
                times = [t for batch, *_ in done for t in batch]
                seconds = max(end for *_, end in done) - min(start for _, _, start, _ in done)
                results.append({
                    "users": count, "requests": len(times), "errors": sum(errors for _, errors, *_ in done),
                    "requests_per_second": round(len(times) / seconds), "p50_ms": percentile(times, 0.5),
                    "p95_ms": percentile(times, 0.95),
                })
        return results
    finally:
        server.terminate()
        server.wait(timeout=20)


def main() -> dict:
    try:
        print("[benchmark] measuring the detection pipeline...")
        pipeline = measure_pipeline()
        print(f"[benchmark] {pipeline}")
        print("[benchmark] measuring dashboard response time with several users...")
        api = measure_api()
        for row in api:
            print(f"[benchmark] {row}")
    finally:
        engine.dispose()
        shutil.rmtree(_TEMP, ignore_errors=True)
    result = {
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "machine": f"{platform.system()} {platform.machine()}, {os.cpu_count()} cores", "database": "SQLite",
        "pipeline": pipeline, "api": api,
    }
    BENCHMARK_PATH.write_text(json.dumps(result, indent=2))
    print(f"[benchmark] saved to {BENCHMARK_PATH}")
    return result


if __name__ == "__main__":
    main()
