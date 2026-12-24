# NetShield AI — AI model metrics, reports, retraining and intrusion forecasting
# Developed by Krish | SKK Projects
import json
import math
import random
from collections import Counter
from datetime import timedelta

import numpy as np
import pandas as pd
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import models
from app.audit import log_action
from app.auth import get_current_user, require_role
from app.database import get_db, utcnow
from app.ml import train as trainer
from app.ml.behavior import analyze_hosts
from app.ml.features import ATTACK_CLASSES
from app.ml.predictor import predictor
from app.routers.analytics import count_per_bucket
from app.services import validation

router = APIRouter(prefix="/api/detection", tags=["AI Detection"])
_training = {"running": False, "last_error": None}


@router.get("/metrics")
def model_metrics(_=Depends(get_current_user)):
    if not trainer.METRICS_PATH.exists():
        raise HTTPException(404, "Model not trained yet")
    data = json.loads(trainer.METRICS_PATH.read_text())
    data["training_in_progress"] = _training["running"]
    data["last_training_error"] = _training["last_error"]
    return data


@router.get("/report", response_class=PlainTextResponse)
def detection_report(_=Depends(get_current_user)):
    if not trainer.REPORT_PATH.exists():
        raise HTTPException(404, "No report yet")
    return trainer.REPORT_PATH.read_text()


def _uses_real_data() -> bool:
    if not trainer.METRICS_PATH.exists():
        return False
    return "synthetic" not in json.loads(trainer.METRICS_PATH.read_text()).get("data_source", "synthetic").lower()


@router.get("/datasets")
def datasets(_=Depends(get_current_user)):
    """Which real datasets this server can train on right now."""
    found = trainer.find_datasets()
    return {
        "cicids2017_files": len(found.get("cicids", [])),
        "unsw_nb15_files": len(found.get("unsw", [])),
        "current_model_uses_real_data": _uses_real_data(),
    }


def _retrain_job(rows: int, chosen: dict):
    _training["last_error"] = None
    try:
        trainer.train(**chosen, rows=rows)
        predictor.reload()
    except Exception as exc:
        _training["last_error"] = str(exc)
    finally:
        _training["running"] = False


@router.post("/retrain", status_code=202)
def retrain(request: Request, background: BackgroundTasks, rows: int = Query(60_000, ge=1_000, le=200_000),
            db: Session = Depends(get_db), admin: models.User = Depends(require_role("admin"))):
    """Train again on CICIDS2017 / UNSW-NB15 when the files are present, otherwise on synthetic data."""
    if _training["running"]:
        raise HTTPException(409, "Training is already running")
    chosen = trainer.find_datasets()
    if not chosen and _uses_real_data():
        # Never silently replace a model trained on real data with a synthetic one
        raise HTTPException(409, "The current model was trained on real datasets, but the dataset files are not on "
                                 "this server. Set DATASET_DIR to the folder that holds them, then retrain.")
    _training["running"] = True  # set now, so a second click cannot start another run
    background.add_task(_retrain_job, rows, chosen)
    source = "CICIDS2017 / UNSW-NB15" if chosen else "synthetic data"
    log_action(db, admin, "model_retrain", f"source={source}, rows={rows}", request)
    return {"message": f"Training started on {source}. This page updates when it finishes, usually within a minute."}


@router.get("/example")
def example_flow(label: str = Query("DDoS"), _=Depends(get_current_user)):
    """One flow of the chosen type for the step-by-step tester: real and unseen by the model when possible."""
    if label not in ATTACK_CLASSES:
        raise HTTPException(422, f"label must be one of {', '.join(ATTACK_CLASSES)}")
    return {"flow": validation.labelled_flow(label), "real_data": validation.validation_table() is not None}


@router.get("/validation-file", response_class=PlainTextResponse)
def validation_file(rows: int = Query(200, ge=10, le=2_000), _=Depends(get_current_user)):
    """A CSV of real CICIDS2017 flows the model never trained on, WITH the correct answers.

    Upload it on the Network traffic page and the app reports how many it got right.
    """
    table = validation.validation_table()
    if table is None:
        raise HTTPException(404, "Train on CICIDS2017 first: the validation file is made from its unseen rows")
    table = table.sample(min(rows, len(table)))
    # The public CSV files have no addresses, so private lab addresses are filled in
    table.insert(0, "src_ip", [f"192.168.10.{random.randint(2, 50)}" for _ in range(len(table))])
    table.insert(1, "dst_ip", "10.0.1.10")
    return table.to_csv(index=False)


@router.get("/validation")
def model_validation(_=Depends(get_current_user)):
    """The AI in use, checked against the correct answers of real flows it never saw."""
    return validation.validate()


@router.get("/behavior")
def behavior(minutes: int = Query(60, ge=1, le=1440), db: Session = Depends(get_db),
             _=Depends(get_current_user)):
    """Behavioural analysis: what each source computer has been doing, compared with the others."""
    flow = models.TrafficFlow
    rows = (db.query(flow.src_ip, flow.dst_ip, flow.dst_port, flow.fwd_packets + flow.bwd_packets,
                     flow.fwd_bytes + flow.bwd_bytes, flow.predicted_attack != "BENIGN", flow.is_anomaly,
                     flow.risk_score, flow.threat_intel_hit)
            .filter(flow.timestamp >= utcnow() - timedelta(minutes=minutes))
            .order_by(flow.id.desc()).limit(50_000).all())
    return {"minutes": minutes, **analyze_hosts(rows)}


@router.get("/forecast")
def intrusion_forecast(bucket_minutes: int = Query(10, ge=1, le=1440), history: int = Query(12, ge=2, le=288),
                       horizon: int = Query(6, ge=1, le=48),
                       db: Session = Depends(get_db), _=Depends(get_current_user)):
    """
    Intrusion forecasting: count attacks in recent time 'buckets', fit a trend line,
    and project it forward. Also gives the chance of at least one attack next bucket.
    """
    now = utcnow()
    start = now - timedelta(minutes=bucket_minutes * history)
    slots = count_per_bucket(db, start, bucket_minutes, history)
    attacks = [slot["attacks"] for slot in slots]
    flow = models.TrafficFlow
    by_type = Counter(dict(
        db.query(flow.predicted_attack, func.count(flow.id))
        .filter(flow.timestamp >= start, flow.predicted_attack != "BENIGN").group_by(flow.predicted_attack).all()))

    x = np.arange(history)
    slope, intercept = np.polyfit(x, attacks, 1) if any(attacks) else (0.0, 0.0)
    recent_avg = float(np.mean(attacks[-3:]))
    forecast = []
    for step in range(1, horizon + 1):
        trend_value = slope * (history - 1 + step) + intercept
        expected = max(0.0, 0.5 * trend_value + 0.5 * recent_avg)  # blend trend + recent average
        forecast.append({
            "time": (now + timedelta(minutes=bucket_minutes * step)).isoformat(),
            "expected_attacks": round(expected, 1),
        })

    next_expected = forecast[0]["expected_attacks"] if forecast else 0
    total_attacks = sum(by_type.values()) or 1
    trend = "rising" if slope > 0.3 else "falling" if slope < -0.3 else "stable"
    return {
        "bucket_minutes": bucket_minutes,
        "history": slots,
        "forecast": forecast,
        "trend": trend,
        # Poisson model: chance of 1+ attacks when we expect 'next_expected' attacks
        "next_bucket_attack_probability": round(1 - math.exp(-next_expected), 3),
        "attack_type_probability": {k: round(v / total_attacks, 3) for k, v in by_type.most_common()},
    }
