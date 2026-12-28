import json
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import joblib
import numpy as np
import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user, log_audit
from app.db.session import get_db
from app.ml.predictor import (
    HIGH_EXPOSURE_PORTS,
    calculate_risk_score,
    compute_flow_behavioral_index,
    get_model_bundle,
    get_training_report,
)
from app.ml.preprocess_and_train import SELECTED_FEATURES
from app.models.ai_detection import AiClassificationRecord, AiWorkflowRun
from app.models.alert import ThreatAlert
from app.models.anomaly import NetworkBehaviorMetric, SuspiciousActivity
from app.models.prediction import PredictedThreat
from app.models.traffic import PacketRecord
from app.models.user import User
from app.schemas.ai_detection import (
    AiDetectionOverviewResponse,
    BehavioralAnalysisResponse,
    BehavioralFeatureProfile,
    ClassificationHistoryItem,
    FlowClassificationRequest,
    FlowClassificationResult,
    PredictionWorkflowResponse,
    WorkflowRunItem,
    WorkflowStageItem,
)

router = APIRouter(prefix="/ai-detection", tags=["AI Detection"])

ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "ml" / "artifacts"
BEST_MODEL_PATH = ARTIFACTS_DIR / "ai_detection_model.joblib"
REPORT_PATH = ARTIFACTS_DIR / "ai_detection_report.json"

_CACHED_AI_BUNDLE: dict[str, Any] | None = None
_CACHED_MTIME: float = 0.0


def _load_report() -> dict[str, Any]:
    if not REPORT_PATH.exists():
        return {}
    try:
        return json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _get_selected_bundle() -> dict[str, Any]:
    """Load and cache the benchmark-selected model artifact."""
    global _CACHED_AI_BUNDLE, _CACHED_MTIME
    if not BEST_MODEL_PATH.exists():
        raise HTTPException(
            status_code=503,
            detail="Selected AI detection model artifact is not trained yet. Run train_ai_detection.",
        )
    mtime = BEST_MODEL_PATH.stat().st_mtime
    if _CACHED_AI_BUNDLE is None or mtime != _CACHED_MTIME:
        _CACHED_AI_BUNDLE = joblib.load(BEST_MODEL_PATH)
        _CACHED_MTIME = mtime
    return _CACHED_AI_BUNDLE


def _build_raw_feature_dict(req: FlowClassificationRequest) -> dict[str, float]:
    total_len_fwd = req.total_fwd_packets * req.fwd_packet_len_mean
    total_len_bwd = req.total_bwd_packets * req.bwd_packet_len_mean
    avg_pkt = (
        (total_len_fwd + total_len_bwd) / max(req.total_fwd_packets + req.total_bwd_packets, 1.0)
    )
    return {
        "Destination Port": float(req.destination_port),
        "Flow Duration": float(req.flow_duration),
        "Total Fwd Packets": float(req.total_fwd_packets),
        "Total Backward Packets": float(req.total_bwd_packets),
        "Total Length of Fwd Packets": float(total_len_fwd),
        "Total Length of Bwd Packets": float(total_len_bwd),
        "Fwd Packet Length Mean": float(req.fwd_packet_len_mean),
        "Bwd Packet Length Mean": float(req.bwd_packet_len_mean),
        "Flow Bytes/s": float(req.flow_bytes_per_s),
        "Flow Packets/s": float(req.flow_packets_per_s),
        "Flow IAT Mean": float(req.flow_iat_mean),
        "Flow IAT Std": float(req.flow_iat_mean * 0.45),
        "Fwd IAT Mean": float(req.flow_iat_mean * 0.9),
        "Bwd IAT Mean": float(req.flow_iat_mean * 1.1),
        "FIN Flag Count": 0.0,
        "SYN Flag Count": float(req.syn_flag_count),
        "RST Flag Count": float(req.rst_flag_count),
        "PSH Flag Count": float(req.psh_flag_count),
        "ACK Flag Count": float(req.ack_flag_count),
        "Average Packet Size": float(avg_pkt),
        "Init_Win_bytes_forward": 29200.0 if req.destination_port in {80, 443, 8080} else 8192.0,
        "Init_Win_bytes_backward": 28960.0 if req.total_bwd_packets > 0 else -1.0,
        "Active Mean": 0.0,
        "Idle Mean": 0.0,
    }


def _classify_feature_dict(raw_flow: dict[str, float]) -> dict[str, Any]:
    """Scale features with the shared RobustScaler and run the selected benchmark model."""
    ai_bundle = _get_selected_bundle()
    base_bundle = get_model_bundle()
    scaler = base_bundle["scaler"]
    clip_low = base_bundle["clip_low"]
    clip_high = base_bundle["clip_high"]

    model = ai_bundle["model"]
    model_name = ai_bundle["model_name"]
    class_names = list(ai_bundle["class_names"])
    benign_idx = class_names.index("BENIGN")

    row_values = []
    for idx, feat in enumerate(SELECTED_FEATURES):
        default_val = float(scaler.center_[idx]) if hasattr(scaler, "center_") else 0.0
        val = float(raw_flow.get(feat, default_val))
        if not np.isfinite(val):
            val = default_val
        row_values.append(float(np.clip(val, clip_low[feat], clip_high[feat])))

    X_df = pd.DataFrame([row_values], columns=SELECTED_FEATURES)
    X_scaled = np.clip(scaler.transform(X_df), -1e5, 1e5).astype(np.float32)

    probs = model.predict_proba(X_scaled)[0]
    pred_idx = int(np.argmax(probs))
    attack_type = class_names[pred_idx]
    confidence_pct = round(float(probs[pred_idx]) * 100.0, 2)
    attack_prob_pct = round((1.0 - float(probs[benign_idx])) * 100.0, 2)

    verdict = "RISKY" if (attack_type != "BENIGN" or attack_prob_pct >= 50.0) else "SAFE"
    dst_port = int(raw_flow.get("Destination Port", 80))
    exposure = HIGH_EXPOSURE_PORTS.get(dst_port, 60.0 if dst_port < 1024 else 42.0)
    behavioral_score = compute_flow_behavioral_index(raw_flow)
    if verdict == "SAFE":
        behavioral_score = min(behavioral_score, 22.0)

    risk_info = calculate_risk_score(
        attack_probability_pct=attack_prob_pct,
        prediction_confidence_pct=confidence_pct,
        predicted_category=attack_type,
        behavioral_anomaly_idx=behavioral_score,
        asset_exposure_idx=exposure,
    )

    class_probs = sorted(
        [
            {"category": cname, "probability_pct": round(float(probs[i]) * 100.0, 2)}
            for i, cname in enumerate(class_names)
        ],
        key=lambda x: x["probability_pct"],
        reverse=True,
    )

    # Compute top feature z-deviations against benign baseline stats
    report = _load_report()
    baseline = report.get("baseline_stats", {})
    feature_signals = []
    for idx, feat in enumerate(SELECTED_FEATURES):
        scaled_val = float(X_scaled[0, idx])
        stat = baseline.get(feat, {"mean": 0.0, "std": 1.0})
        z_val = abs(scaled_val - float(stat["mean"])) / max(float(stat["std"]), 0.1)
        feature_signals.append(
            {
                "feature": feat,
                "raw_value": round(float(raw_flow.get(feat, 0.0)), 2),
                "z_deviation": round(min(z_val, 25.0), 2),
            }
        )
    feature_signals.sort(key=lambda x: x["z_deviation"], reverse=True)

    return {
        "model_used": model_name,
        "verdict": verdict,
        "attack_type": attack_type,
        "confidence_pct": confidence_pct,
        "attack_probability_pct": attack_prob_pct,
        "risk_score_100": risk_info["risk_score_100"],
        "risk_level": risk_info["risk_level"],
        "behavioral_deviation_score": round(behavioral_score, 1),
        "class_probabilities": class_probs,
        "top_feature_signals": feature_signals[:6],
        "recommendation": (
            f"Block or rate-limit {attack_type} traffic targeting port {dst_port} and review correlated alerts."
            if verdict == "RISKY"
            else "Traffic matches benign CICIDS2017 baseline behavior. Continue standard monitoring."
        ),
    }


def _next_code(db: Session, model_cls, col_attr, prefix: str) -> str:
    count = db.query(model_cls).count() + 1
    stamp = int(time.time()) % 100000
    return f"{prefix}-{stamp}-{count:03d}"


def _derive_behavioral_analysis(db: Session) -> BehavioralAnalysisResponse:
    metrics = db.query(NetworkBehaviorMetric).all()
    suspicious_open = (
        db.query(SuspiciousActivity)
        .filter(SuspiciousActivity.status.in_(["DETECTED", "REPORTED_TO_LEAD"]))
        .count()
    )
    packets = db.query(PacketRecord).order_by(PacketRecord.timestamp.desc()).limit(2000).all()
    total_packets = len(packets)

    nominal = [m for m in metrics if (m.status or "").upper() == "NOMINAL"]
    deviations = [m for m in metrics if (m.status or "").upper() != "NOMINAL"]

    # Build feature-level behavioral profile comparing observed packet statistics against benign baseline
    if packets:
        lengths = [float(p.packet_length or 0) for p in packets]
        avg_len = float(np.mean(lengths))
        syn_count = sum(1 for p in packets if p.flags and "S" in p.flags.upper())
        rst_count = sum(1 for p in packets if p.flags and "R" in p.flags.upper())
        syn_ratio = syn_count / max(total_packets, 1)
        rst_ratio = rst_count / max(total_packets, 1)
        unique_ports = len({p.dst_port for p in packets if p.dst_port})
        unique_src = len({p.src_ip for p in packets})
    else:
        avg_len = 0.0
        syn_ratio = 0.0
        rst_ratio = 0.0
        unique_ports = 0
        unique_src = 0

    profiles_spec = [
        ("Mean Packet Size (Bytes)", 420.0, 180.0, avg_len, "Measures payload density against typical enterprise HTTP/TLS frames."),
        ("SYN Flag Ratio", 0.14, 0.08, syn_ratio, "Detects handshake asymmetry associated with SYN floods or port scanning."),
        ("RST Flag Ratio", 0.05, 0.04, rst_ratio, "Highlights abrupt connection resets common during brute-force probing."),
        ("Unique Destination Ports", 18.0, 12.0, float(unique_ports), "Elevated port spread flags horizontal or vertical reconnaissance sweeps."),
        ("Active Source Host Spread", 16.0, 10.0, float(unique_src), "Sudden expansion in external talkers may indicate botnet or DDoS activity."),
    ]

    feature_profiles: list[BehavioralFeatureProfile] = []
    high_z_count = 0
    for name, mean, std, obs, note in profiles_spec:
        z = round((obs - mean) / max(std, 0.01), 2)
        abs_z = abs(z)
        if abs_z >= 2.5:
            status = "ANOMALOUS"
            high_z_count += 1
        elif abs_z >= 1.5:
            status = "DRIFT"
        else:
            status = "NORMAL"
        feature_profiles.append(
            BehavioralFeatureProfile(
                feature=name,
                baseline_mean=round(mean, 2),
                observed_value=round(obs, 2),
                z_score=z,
                status=status,
                assessment=note,
            )
        )

    nominal_ratio = (len(nominal) / len(metrics)) if metrics else 1.0
    health_score = round(
        max(
            35.0,
            min(
                99.0,
                58.0 + (nominal_ratio * 30.0) - (high_z_count * 6.0) - min(18.0, suspicious_open * 3.5),
            ),
        ),
        1,
    )

    if high_z_count >= 2 or (deviations and suspicious_open >= 2):
        overall_status = "ANOMALOUS"
        summary = (
            f"Behavioral profiling detected {high_z_count} significant feature deviation(s) alongside "
            f"{suspicious_open} active suspicious host event(s). Immediate inspection via Anomaly Detection is advised."
        )
    elif deviations or high_z_count == 1 or suspicious_open > 0:
        overall_status = "DRIFT_DETECTED"
        summary = (
            f"Moderate behavioral drift observed across {len(deviations)} tracked network metric(s) "
            f"and {suspicious_open} unresolved suspicious event(s)."
        )
    else:
        overall_status = "NORMAL"
        summary = "Network traffic behavior remains tightly aligned with CICIDS2017 benign baselines."

    metric_rows = [
        {
            "metric_name": m.metric_name,
            "protocol_layer": m.protocol_layer,
            "baseline_mean": m.baseline_mean,
            "observed_value": m.observed_value,
            "unit": m.unit,
            "z_score": m.z_score,
            "status": m.status,
            "diagnosis": m.technical_diagnosis,
        }
        for m in metrics
    ]

    return BehavioralAnalysisResponse(
        overall_status=overall_status,
        behavioral_health_score_100=health_score,
        nominal_metrics_count=len(nominal),
        deviation_metrics_count=len(deviations),
        active_suspicious_count=suspicious_open,
        total_packets_inspected=total_packets,
        summary=summary,
        feature_profiles=feature_profiles,
        network_metrics=metric_rows,
        evaluated_at=datetime.now(timezone.utc),
    )


def ensure_initial_ai_detection_records(db: Session) -> None:
    """Seed baseline classification history and one workflow run if empty."""
    if db.query(AiWorkflowRun).count() > 0 or db.query(AiClassificationRecord).count() > 0:
        return
    if not BEST_MODEL_PATH.exists():
        return

    report = _load_report()
    model_name = report.get("selected_model", {}).get("name", "XGBoost")
    now = datetime.now(timezone.utc)

    baseline_run = AiWorkflowRun(
        run_code="WF-INIT-001",
        source_label="CICIDS2017 Baseline Telemetry Verification",
        model_used=model_name,
        flows_analyzed=5,
        attacks_detected=4,
        safe_flows=1,
        dominant_attack_type="DDoS",
        risk_level="CRITICAL",
        behavioral_status="DRIFT_DETECTED",
        avg_risk_score=74.8,
        avg_confidence_pct=98.4,
        duration_ms=42.6,
        executed_by="system",
        created_at=now,
    )
    db.add(baseline_run)
    db.commit()
    db.refresh(baseline_run)

    samples = [
        ("198.51.100.14", 80, "RISKY", "DDoS", 99.6, 99.8, 93.4, "CRITICAL", 88.0, "High-rate SYN/HTTP volumetric flood targeting web edge."),
        ("203.0.113.25", 22, "RISKY", "Brute Force", 98.9, 98.4, 82.1, "HIGH", 72.5, "Repeated SSH-Patator credential attempts detected."),
        ("192.0.2.77", 8080, "RISKY", "PortScan", 97.4, 96.2, 68.5, "HIGH", 64.0, "Sequential TCP half-open port reconnaissance sweep."),
        ("185.220.101.9", 443, "RISKY", "DoS", 99.1, 98.9, 86.2, "CRITICAL", 81.0, "Sustained slow-read application-layer exhaustion burst."),
        ("10.0.1.45", 443, "SAFE", "BENIGN", 99.5, 0.5, 11.2, "LOW", 12.0, "Standard authenticated TLS session matching baseline."),
    ]
    for idx, (src, port, verdict, atk, conf, prob, risk, rlvl, dev, notes) in enumerate(samples, start=1):
        db.add(
            AiClassificationRecord(
                classification_code=f"CLS-INIT-{idx:03d}",
                source_ip=src,
                destination_port=port,
                model_used=model_name,
                verdict=verdict,
                attack_type=atk,
                confidence_pct=conf,
                attack_probability_pct=prob,
                risk_score_100=risk,
                risk_level=rlvl,
                behavioral_deviation_score=dev,
                notes=notes,
                workflow_run_id=baseline_run.id,
                classified_at=now,
            )
        )
    db.commit()


@router.get("/overview", response_model=AiDetectionOverviewResponse)
def get_ai_detection_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return high-level KPI metrics across model training, classification, behavior, and workflows."""
    ensure_initial_ai_detection_records(db)
    report = _load_report()
    sel = report.get("selected_model", {})
    datasets = report.get("datasets", [])
    primary_ds = datasets[0]["name"] if datasets else "CICIDS2017"

    total_cls = db.query(AiClassificationRecord).count()
    risky_cls = db.query(AiClassificationRecord).filter(AiClassificationRecord.verdict == "RISKY").count()
    safe_cls = total_cls - risky_cls
    wf_count = db.query(AiWorkflowRun).count()
    behav = _derive_behavioral_analysis(db)

    return AiDetectionOverviewResponse(
        selected_model_name=sel.get("name", "XGBoost"),
        selected_model_accuracy_pct=float(sel.get("accuracy_pct", 0.0)),
        selected_model_f1_macro_pct=float(sel.get("f1_macro_pct", 0.0)),
        selected_model_cv_pct=float(sel.get("cv_mean_pct", 0.0)),
        algorithms_evaluated=len(report.get("algorithms", [])),
        total_classifications=total_cls,
        risky_classifications=risky_cls,
        safe_classifications=safe_cls,
        workflow_runs_count=wf_count,
        behavioral_status=behav.overall_status,
        dataset_name=primary_ds,
        artifact_ready=BEST_MODEL_PATH.exists(),
        artifact_filename=sel.get("artifact_filename", "ai_detection_model.joblib"),
        evaluated_at=datetime.now(timezone.utc),
    )


@router.get("/training")
def get_training_benchmark(
    current_user: User = Depends(get_current_user),
):
    """Return complete multi-algorithm benchmark report, CV folds, and selected model details."""
    report = _load_report()
    if not report:
        raise HTTPException(
            status_code=503,
            detail="AI detection benchmark report not found. Run app.ml.train_ai_detection first.",
        )
    try:
        base_report = get_training_report()
        report["representative_flows"] = base_report.get("representative_flows", {})
    except Exception:
        report.setdefault("representative_flows", {})
    return report


@router.get("/model/download")
def download_selected_model(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Download the highest-performing trained model artifact (.joblib)."""
    if not BEST_MODEL_PATH.exists():
        raise HTTPException(status_code=404, detail="Trained model artifact not found.")

    report = _load_report()
    sel_name = report.get("selected_model", {}).get("key", "best_model")
    filename = f"netshield_ai_detection_{sel_name}.joblib"

    log_audit(
        db,
        action="AI_MODEL_DOWNLOADED",
        target_type="ML_MODEL",
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=sel_name,
        details={"filename": filename},
        ip_address=get_client_ip(request),
    )

    return FileResponse(
        path=str(BEST_MODEL_PATH),
        media_type="application/octet-stream",
        filename=filename,
    )


@router.post("/classify", response_model=FlowClassificationResult)
def classify_flow(
    payload: FlowClassificationRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Classify a single network flow as Safe or Risky and identify the attack category."""
    raw_flow = _build_raw_feature_dict(payload)
    if payload.features:
        for key, val in payload.features.items():
            if key in SELECTED_FEATURES:
                raw_flow[key] = float(val)
    result = _classify_feature_dict(raw_flow)
    code = _next_code(db, AiClassificationRecord, AiClassificationRecord.classification_code, "CLS")
    now = datetime.now(timezone.utc)

    record = AiClassificationRecord(
        classification_code=code,
        source_ip=payload.source_ip,
        destination_port=payload.destination_port,
        model_used=result["model_used"],
        verdict=result["verdict"],
        attack_type=result["attack_type"],
        confidence_pct=result["confidence_pct"],
        attack_probability_pct=result["attack_probability_pct"],
        risk_score_100=result["risk_score_100"],
        risk_level=result["risk_level"],
        behavioral_deviation_score=result["behavioral_deviation_score"],
        notes=payload.label_hint or result["recommendation"],
        classified_at=now,
    )
    db.add(record)
    db.commit()

    log_audit(
        db,
        action="AI_FLOW_CLASSIFIED",
        target_type="ML_CLASSIFICATION",
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=code,
        details={"verdict": result["verdict"], "attack_type": result["attack_type"]},
        ip_address=get_client_ip(request),
    )

    return FlowClassificationResult(
        classification_code=code,
        source_ip=payload.source_ip,
        destination_port=payload.destination_port,
        classified_at=now,
        **result,
    )


@router.get("/classifications", response_model=list[ClassificationHistoryItem])
def list_classifications(
    verdict: Optional[str] = Query(None, description="Filter by SAFE or RISKY"),
    attack_type: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List persisted attack classifications ordered by newest first."""
    ensure_initial_ai_detection_records(db)
    query = db.query(AiClassificationRecord)
    if verdict and verdict.upper() != "ALL":
        query = query.filter(AiClassificationRecord.verdict == verdict.upper())
    if attack_type and attack_type.upper() != "ALL":
        query = query.filter(AiClassificationRecord.attack_type == attack_type)
    return query.order_by(AiClassificationRecord.classified_at.desc()).limit(limit).all()


@router.get("/behavioral-analysis", response_model=BehavioralAnalysisResponse)
def get_behavioral_analysis(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return ML-correlated behavioral deviation profiling against benign baselines."""
    return _derive_behavioral_analysis(db)


@router.get("/workflows", response_model=PredictionWorkflowResponse)
def get_prediction_workflows(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return live 7-stage end-to-end prediction pipeline status and recent workflow executions."""
    ensure_initial_ai_detection_records(db)
    report = _load_report()
    sel = report.get("selected_model", {})
    pkt_count = db.query(PacketRecord).count()
    cls_count = db.query(AiClassificationRecord).count()
    pred_count = db.query(PredictedThreat).count()
    alert_count = db.query(ThreatAlert).count()
    behav = _derive_behavioral_analysis(db)
    recent_runs = db.query(AiWorkflowRun).order_by(AiWorkflowRun.created_at.desc()).limit(15).all()

    stages = [
        WorkflowStageItem(
            step=1,
            key="ingestion",
            name="Data Ingestion",
            status="READY" if pkt_count > 0 else "IDLE",
            metric_label=f"{pkt_count:,} captured packets",
            description="Ingests live or uploaded network packet captures alongside CICIDS2017 flow datasets.",
            route="traffic",
        ),
        WorkflowStageItem(
            step=2,
            key="preprocessing",
            name="Preprocessing & Scaling",
            status="READY",
            metric_label="RobustScaler + IQR Clipping",
            description="Removes NaN/Inf values, clips 99.9th percentile outliers, and normalizes 24 flow features.",
            route=None,
        ),
        WorkflowStageItem(
            step=3,
            key="feature_selection",
            name="Feature Extraction",
            status="READY",
            metric_label="24 flow features mapped",
            description="Extracts packet rates, IAT statistics, TCP flags, window sizes, and byte distributions.",
            route=None,
        ),
        WorkflowStageItem(
            step=4,
            key="model_selection",
            name="Model Training & Selection",
            status="ACTIVE" if BEST_MODEL_PATH.exists() else "PENDING",
            metric_label=f"{sel.get('name', 'XGBoost')} ({sel.get('accuracy_pct', 0)}%)",
            description="Benchmarks 5 algorithms with 5-fold Stratified CV and activates the top-performing classifier.",
            route=None,
        ),
        WorkflowStageItem(
            step=5,
            key="classification",
            name="Attack Classification",
            status="ACTIVE",
            metric_label=f"{cls_count} flows classified",
            description="Predicts Safe vs Risky verdict and assigns specific attack category with confidence scores.",
            route=None,
        ),
        WorkflowStageItem(
            step=6,
            key="behavioral",
            name="Behavioral Analysis",
            status=behav.overall_status,
            metric_label=f"Health {behav.behavioral_health_score_100}/100",
            description="Measures Z-score drift against benign CICIDS2017 feature means and active suspicious events.",
            route="anomaly",
        ),
        WorkflowStageItem(
            step=7,
            key="escalation",
            name="Risk Scoring & Alerting",
            status="ACTIVE",
            metric_label=f"{pred_count} predictions • {alert_count} alerts",
            description="Scores risk 0-100 and hands off critical detections to Intrusion Prediction and Alerts.",
            route="alerts",
        ),
    ]

    return PredictionWorkflowResponse(
        pipeline_status="OPERATIONAL" if BEST_MODEL_PATH.exists() else "DEGRADED",
        active_model=sel.get("name", "XGBoost"),
        stages=stages,
        recent_runs=[WorkflowRunItem.model_validate(r) for r in recent_runs],
        evaluated_at=datetime.now(timezone.utc),
    )


@router.post("/workflows/run", response_model=WorkflowRunItem)
def run_prediction_workflow(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Execute an end-to-end ML workflow across captured network flows and persist all results."""
    t0 = time.perf_counter()
    packets = db.query(PacketRecord).order_by(PacketRecord.timestamp.desc()).limit(600).all()

    grouped: dict[str, list[PacketRecord]] = defaultdict(list)
    for p in packets:
        grouped[p.src_ip].append(p)

    # Select up to 6 highest-volume active source hosts to keep scan responsive
    top_hosts = sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True)[:6]
    if not top_hosts:
        raise HTTPException(
            status_code=400,
            detail="No captured network packets available. Generate or upload traffic in Network Monitoring first.",
        )

    ai_bundle = _get_selected_bundle()
    model_name = ai_bundle["model_name"]
    results = []
    behav = _derive_behavioral_analysis(db)

    run_code = _next_code(db, AiWorkflowRun, AiWorkflowRun.run_code, "WF")
    now = datetime.now(timezone.utc)
    wf_run = AiWorkflowRun(
        run_code=run_code,
        source_label=f"Live Capture Scan ({len(packets)} recent packets, {len(top_hosts)} hosts)",
        model_used=model_name,
        flows_analyzed=0,
        attacks_detected=0,
        safe_flows=0,
        dominant_attack_type="BENIGN",
        risk_level="LOW",
        behavioral_status=behav.overall_status,
        avg_risk_score=0.0,
        avg_confidence_pct=0.0,
        duration_ms=0.0,
        executed_by=current_user.username,
        created_at=now,
    )
    db.add(wf_run)
    db.commit()
    db.refresh(wf_run)

    attack_counter: Counter[str] = Counter()
    for idx, (src_ip, pkts) in enumerate(top_hosts, start=1):
        lengths = [float(p.packet_length or 64) for p in pkts]
        avg_len = float(np.mean(lengths))
        dst_ports = [int(p.dst_port) for p in pkts if p.dst_port]
        top_port = Counter(dst_ports).most_common(1)[0][0] if dst_ports else 80
        syn_cnt = float(sum(1 for p in pkts if p.flags and "S" in p.flags.upper()))
        rst_cnt = float(sum(1 for p in pkts if p.flags and "R" in p.flags.upper()))
        psh_cnt = float(sum(1 for p in pkts if p.flags and "P" in p.flags.upper()))
        ack_cnt = float(sum(1 for p in pkts if p.flags and "A" in p.flags.upper()))
        total_len = sum(lengths)
        duration_us = max(1000.0, float(len(pkts) * 4200.0))

        raw_flow = {
            "Destination Port": float(top_port),
            "Flow Duration": duration_us,
            "Total Fwd Packets": float(len(pkts)),
            "Total Backward Packets": float(max(1, len(pkts) // 2)),
            "Total Length of Fwd Packets": total_len * 0.65,
            "Total Length of Bwd Packets": total_len * 0.35,
            "Fwd Packet Length Mean": avg_len * 1.05,
            "Bwd Packet Length Mean": avg_len * 0.95,
            "Flow Bytes/s": (total_len / (duration_us / 1_000_000.0)),
            "Flow Packets/s": (len(pkts) / (duration_us / 1_000_000.0)),
            "Flow IAT Mean": duration_us / max(len(pkts), 1),
            "Flow IAT Std": (duration_us / max(len(pkts), 1)) * 0.4,
            "Fwd IAT Mean": duration_us / max(len(pkts), 1),
            "Bwd IAT Mean": duration_us / max(len(pkts), 1),
            "FIN Flag Count": 0.0,
            "SYN Flag Count": syn_cnt,
            "RST Flag Count": rst_cnt,
            "PSH Flag Count": psh_cnt,
            "ACK Flag Count": ack_cnt,
            "Average Packet Size": avg_len,
            "Init_Win_bytes_forward": 29200.0 if top_port in {80, 443} else 8192.0,
            "Init_Win_bytes_backward": 28960.0,
            "Active Mean": 0.0,
            "Idle Mean": 0.0,
        }
        res = _classify_feature_dict(raw_flow)
        results.append(res)
        if res["verdict"] == "RISKY":
            attack_counter[res["attack_type"]] += 1

        cls_code = f"CLS-{run_code}-{idx:02d}"
        db.add(
            AiClassificationRecord(
                classification_code=cls_code,
                source_ip=src_ip,
                destination_port=top_port,
                model_used=res["model_used"],
                verdict=res["verdict"],
                attack_type=res["attack_type"],
                confidence_pct=res["confidence_pct"],
                attack_probability_pct=res["attack_probability_pct"],
                risk_score_100=res["risk_score_100"],
                risk_level=res["risk_level"],
                behavioral_deviation_score=res["behavioral_deviation_score"],
                notes=f"Batch workflow {run_code}: {len(pkts)} packets aggregated.",
                workflow_run_id=wf_run.id,
                classified_at=now,
            )
        )

    attacks_detected = sum(1 for r in results if r["verdict"] == "RISKY")
    safe_flows = len(results) - attacks_detected
    avg_risk = round(sum(r["risk_score_100"] for r in results) / max(len(results), 1), 1)
    avg_conf = round(sum(r["confidence_pct"] for r in results) / max(len(results), 1), 1)
    dominant = attack_counter.most_common(1)[0][0] if attack_counter else "BENIGN"

    if avg_risk >= 75.0 or attacks_detected >= 3:
        risk_lvl = "CRITICAL"
    elif avg_risk >= 50.0 or attacks_detected >= 2:
        risk_lvl = "HIGH"
    elif attacks_detected >= 1:
        risk_lvl = "MEDIUM"
    else:
        risk_lvl = "LOW"

    wf_run.flows_analyzed = len(results)
    wf_run.attacks_detected = attacks_detected
    wf_run.safe_flows = safe_flows
    wf_run.dominant_attack_type = dominant
    wf_run.risk_level = risk_lvl
    wf_run.avg_risk_score = avg_risk
    wf_run.avg_confidence_pct = avg_conf
    wf_run.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    wf_run.stage_summary_json = json.dumps({
        "packets_ingested": len(packets),
        "hosts_evaluated": len(top_hosts),
        "attacks_detected": attacks_detected,
        "behavioral_status": behav.overall_status,
    })

    db.commit()
    db.refresh(wf_run)

    log_audit(
        db,
        action="AI_WORKFLOW_EXECUTED",
        target_type="ML_WORKFLOW",
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=run_code,
        details={"flows": len(results), "attacks": attacks_detected, "dominant": dominant},
        ip_address=get_client_ip(request),
    )

    return WorkflowRunItem.model_validate(wf_run)
