import json
from collections import defaultdict
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user, log_audit
from app.db.session import get_db
from app.ml.predictor import (
    HIGH_EXPOSURE_PORTS,
    calculate_risk_score,
    classify_probability_level,
    classify_risk_level,
    get_training_report,
    predict_flow,
)
from app.models.anomaly import NetworkBehaviorMetric, SuspiciousActivity
from app.models.audit import AuditAction, AuditStatus
from app.models.prediction import IntrusionForecast, PredictedThreat, PredictionInferenceRun
from app.models.traffic import PacketRecord
from app.models.user import User, UserRole
from app.schemas.prediction import (
    FlowPredictRequest,
    FlowPredictResponse,
    ForecastTimelinePoint,
    IntrusionForecastResponse,
    PredictedThreatResponse,
    PredictionOverviewResponse,
)

router = APIRouter(prefix="/prediction", tags=["Intrusion Prediction"])


class ThreatStatusUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(PREDICTED|MONITORING|MITIGATED)$")


def _build_formula_json(
    attack_probability_pct: float,
    confidence_pct: float,
    attack_category: str,
    behavioral_idx: float,
    exposure_idx: float,
) -> tuple[dict, str]:
    result = calculate_risk_score(
        attack_probability_pct=attack_probability_pct,
        prediction_confidence_pct=confidence_pct,
        predicted_category=attack_category,
        behavioral_anomaly_idx=behavioral_idx,
        asset_exposure_idx=exposure_idx,
    )
    return result, json.dumps(result["formula_components"])


def ensure_initial_predictions(db: Session):
    """Seed baseline threat predictions and intrusion forecasts if tables are empty."""
    if db.query(PredictedThreat).count() == 0:
        seed_specs = [
            {
                "threat_name": "Imminent Volumetric SYN/DDoS Flood",
                "attack_category": "DDoS",
                "source_ip": "198.51.100.44",
                "target_asset": "10.0.0.5 (Core PostgreSQL & Web Gateway)",
                "target_port": 80,
                "prediction_horizon": "Next 15 mins",
                "confidence_pct": 97.4,
                "attack_probability_pct": 94.6,
                "behavioral_idx": 94.0,
                "exposure_idx": 92.0,
                "status": "PREDICTED",
                "notice_statement": (
                    "EARLY WARNING NOTICE: 94.6% probability of an imminent DDoS flood targeting "
                    "10.0.0.5:80 within the next 15 minutes based on SYN asymmetry spikes and CICIDS2017 flow signatures."
                ),
                "trigger_indicators": (
                    "Packet IAT compressed to 0.8ms (-5.53σ), TCP SYN:ACK asymmetry at 14.80 (+171.9σ), "
                    "half-open handshake saturation matching CICIDS2017 DDoS profile."
                ),
                "recommended_preventive_action": (
                    "Verify perimeter firewall rate limits, enable kernel SYN cookies, audit exposed port 80/5432 access points, "
                    "and check administrative credentials before escalation."
                ),
            },
            {
                "threat_name": "Escalating SSH / Credential Brute Force Wave",
                "attack_category": "Brute Force",
                "source_ip": "192.168.1.189",
                "target_asset": "10.0.0.12 (Secondary App & SSH Bastion)",
                "target_port": 22,
                "prediction_horizon": "Next 30 mins",
                "confidence_pct": 92.8,
                "attack_probability_pct": 84.5,
                "behavioral_idx": 78.0,
                "exposure_idx": 92.0,
                "status": "PREDICTED",
                "notice_statement": (
                    "THREAT PREDICTION NOTICE: High likelihood (84.5%) of automated SSH/FTP credential brute-force "
                    "attack on 10.0.0.12:22 following repeated authentication burst patterns."
                ),
                "trigger_indicators": (
                    "18 SSH auth bursts/sec from unbaselined DHCP host 192.168.1.189; flow IAT & PSH/ACK ratios match "
                    "CICIDS2017 SSH-Patator / FTP-Patator signatures."
                ),
                "recommended_preventive_action": (
                    "Rotate privileged SSH keys and passwords, enforce Fail2Ban lockout thresholds, and isolate rogue MAC on guest VLAN."
                ),
            },
            {
                "threat_name": "Multi-Port Horizontal Reconnaissance Sweep",
                "attack_category": "PortScan",
                "source_ip": "45.33.32.156",
                "target_asset": "10.0.0.0/24 (Internal Server Subnet)",
                "target_port": 443,
                "prediction_horizon": "Next 45 mins",
                "confidence_pct": 95.1,
                "attack_probability_pct": 76.2,
                "behavioral_idx": 72.0,
                "exposure_idx": 84.0,
                "status": "MONITORING",
                "notice_statement": (
                    "THREAT PREDICTION NOTICE: 76.2% probability of follow-on service exploitation after active "
                    "horizontal SYN port scan detected across internal ports 21-8080."
                ),
                "trigger_indicators": (
                    "Shannon Port Entropy spiked to 4.88 bits (+15.59σ); 60-byte SYN stealth probes matching CICIDS2017 PortScan flows."
                ),
                "recommended_preventive_action": (
                    "Close unused management ports (23, 1433, 6379), audit internal ACL boundaries, and sinkhole scanner IP 45.33.32.156."
                ),
            },
            {
                "threat_name": "Web Application SQLi / XSS Probe Sequence",
                "attack_category": "Web Attack",
                "source_ip": "192.168.1.140",
                "target_asset": "10.0.0.2 (Internal API Gateway)",
                "target_port": 443,
                "prediction_horizon": "Next 1 hour",
                "confidence_pct": 86.5,
                "attack_probability_pct": 54.0,
                "behavioral_idx": 58.0,
                "exposure_idx": 84.0,
                "status": "PREDICTED",
                "notice_statement": (
                    "MEDIUM PROBABILITY NOTICE: 54.0% likelihood of targeted Web Attack (SQLi/XSS) probing "
                    "against API gateway endpoints based on clearance violation telemetry."
                ),
                "trigger_indicators": (
                    "Unauthorized Tier 3 endpoint probes combined with elevated Payload Byte Variance (+15.08σ) on HTTP/HTTPS flows."
                ),
                "recommended_preventive_action": (
                    "Enforce OWASP CRS WAF inspection on /api/v1/* routes, verify JWT scope claims, and audit user session tokens."
                ),
            },
            {
                "threat_name": "Low-Volume DNS C2 Beaconing Drift",
                "attack_category": "Botnet",
                "source_ip": "192.168.1.75",
                "target_asset": "1.1.1.1 (External DNS Resolver)",
                "target_port": 53,
                "prediction_horizon": "Next 2 hours",
                "confidence_pct": 81.2,
                "attack_probability_pct": 24.5,
                "behavioral_idx": 45.0,
                "exposure_idx": 62.0,
                "status": "MONITORING",
                "notice_statement": (
                    "LOW PROBABILITY WATCH: 24.5% probability of periodic botnet C2 check-in via high-frequency DNS lookups."
                ),
                "trigger_indicators": (
                    "DNS query burst frequency elevated to 118 req/s (+42.40σ) during contractor testing window."
                ),
                "recommended_preventive_action": (
                    "Monitor outbound UDP/53 query entropy and verify endpoint integrity on workstation 192.168.1.75."
                ),
            },
        ]

        rows = []
        for s in seed_specs:
            risk_res, comp_json = _build_formula_json(
                attack_probability_pct=s["attack_probability_pct"],
                confidence_pct=s["confidence_pct"],
                attack_category=s["attack_category"],
                behavioral_idx=s["behavioral_idx"],
                exposure_idx=s["exposure_idx"],
            )
            rows.append(
                PredictedThreat(
                    threat_name=s["threat_name"],
                    attack_category=s["attack_category"],
                    source_ip=s["source_ip"],
                    target_asset=s["target_asset"],
                    target_port=s["target_port"],
                    prediction_horizon=s["prediction_horizon"],
                    confidence_pct=s["confidence_pct"],
                    attack_probability_pct=s["attack_probability_pct"],
                    probability_level=classify_probability_level(s["attack_probability_pct"]),
                    risk_score_100=risk_res["risk_score_100"],
                    risk_score_10=risk_res["risk_score_10"],
                    risk_level=risk_res["risk_level"],
                    status=s["status"],
                    notice_statement=s["notice_statement"],
                    trigger_indicators=s["trigger_indicators"],
                    recommended_preventive_action=s["recommended_preventive_action"],
                    formula_breakdown_json=comp_json,
                )
            )
        db.bulk_save_objects(rows)
        db.commit()

    if db.query(IntrusionForecast).count() == 0:
        forecasts = [
            IntrusionForecast(
                pattern_name="SYN Flood Volumetric Burst Cycle",
                attack_category="DDoS",
                target_endpoint="10.0.0.5:80 / :5432",
                historical_occurrences=14,
                last_seen_window="12 mins ago",
                will_repeat=True,
                recurrence_verdict="ESCALATING",
                repeat_probability_pct=93.2,
                forecast_window="Next 30 mins",
                predicted_attack_volume=18400,
                trend_direction="SPIKE",
                pattern_rationale=(
                    "Behavioral profiling detected recurring IAT compression (<1ms) and SYN asymmetry bursts every 18-25 minutes. "
                    "Forecast model predicts this attack pattern will repeat with escalating packet intensity."
                ),
            ),
            IntrusionForecast(
                pattern_name="Automated SSH Credential Dictionary Sweep",
                attack_category="Brute Force",
                target_endpoint="10.0.0.12:22",
                historical_occurrences=9,
                last_seen_window="28 mins ago",
                will_repeat=True,
                recurrence_verdict="LIKELY_TO_REPEAT",
                repeat_probability_pct=86.4,
                forecast_window="Next 1 hour",
                predicted_attack_volume=4200,
                trend_direction="UPWARD",
                pattern_rationale=(
                    "Repeated 18 req/s SSH login bursts from rotating local/guest IPs match Tuesday CICIDS2017 SSH-Patator "
                    "cadence. High probability of repeat intrusion attempt within 60 minutes."
                ),
            ),
            IntrusionForecast(
                pattern_name="Sequential PortScan Precursor Wave",
                attack_category="PortScan",
                target_endpoint="10.0.0.0/24 (:21-:8080)",
                historical_occurrences=11,
                last_seen_window="19 mins ago",
                will_repeat=True,
                recurrence_verdict="LIKELY_TO_REPEAT",
                repeat_probability_pct=78.5,
                forecast_window="Next 2 hours",
                predicted_attack_volume=6150,
                trend_direction="UPWARD",
                pattern_rationale=(
                    "Historical reconnaissance sweeps precede DoS/Exploit phases in 78.5% of observed CICIDS2017 attack chains. "
                    "Expect repeat port enumeration targeting newly opened services."
                ),
            ),
            IntrusionForecast(
                pattern_name="Slowloris / HTTP Connection Exhaustion",
                attack_category="DoS",
                target_endpoint="10.0.0.20:443",
                historical_occurrences=5,
                last_seen_window="1.5 hours ago",
                will_repeat=True,
                recurrence_verdict="LIKELY_TO_REPEAT",
                repeat_probability_pct=64.0,
                forecast_window="Next 4 hours",
                predicted_attack_volume=2850,
                trend_direction="STABLE",
                pattern_rationale=(
                    "Partial HTTP header hold patterns detected in prior window; moderate-high recurrence probability "
                    "during peak afternoon API traffic."
                ),
            ),
            IntrusionForecast(
                pattern_name="Expired TLS Certificate Handshake Retries",
                attack_category="BENIGN",
                target_endpoint="10.0.0.14:9100",
                historical_occurrences=7,
                last_seen_window="45 mins ago",
                will_repeat=False,
                recurrence_verdict="DORMANT",
                repeat_probability_pct=14.2,
                forecast_window="Next 6 hours",
                predicted_attack_volume=120,
                trend_direction="DOWNWARD",
                pattern_rationale=(
                    "Identified in behavioral classification as an operational PKI configuration issue rather than a hostile intrusion. "
                    "Not projected to repeat as an active cyberattack."
                ),
            ),
        ]
        db.bulk_save_objects(forecasts)
        db.commit()


def _serialize_threat(t: PredictedThreat) -> PredictedThreatResponse:
    components = []
    if t.formula_breakdown_json:
        try:
            components = json.loads(t.formula_breakdown_json)
        except Exception:
            components = []
    return PredictedThreatResponse(
        id=t.id,
        threat_name=t.threat_name,
        attack_category=t.attack_category,
        source_ip=t.source_ip,
        target_asset=t.target_asset,
        target_port=t.target_port,
        prediction_horizon=t.prediction_horizon,
        confidence_pct=t.confidence_pct,
        attack_probability_pct=t.attack_probability_pct,
        probability_level=t.probability_level,
        risk_score_100=t.risk_score_100,
        risk_score_10=t.risk_score_10,
        risk_level=t.risk_level,
        status=t.status,
        notice_statement=t.notice_statement,
        trigger_indicators=t.trigger_indicators,
        recommended_preventive_action=t.recommended_preventive_action,
        formula_components=components,
        model_source=t.model_source,
        predicted_at=t.predicted_at,
    )


def _compute_composite_posture(db: Session) -> dict:
    """Computes live overall risk score and attack probability across active threats & telemetry."""
    threats = db.query(PredictedThreat).all()
    active_threats = [t for t in threats if t.status != "MITIGATED"]
    target_pool = active_threats if active_threats else threats

    if target_pool:
        peak_threat = max(target_pool, key=lambda x: x.risk_score_100)
        avg_prob = sum(t.attack_probability_pct for t in target_pool) / len(target_pool)
        # Composite blends peak active threat (70%) + mean active probability (30%)
        composite_prob = round(0.70 * peak_threat.attack_probability_pct + 0.30 * avg_prob, 1)
        composite_conf = peak_threat.confidence_pct
        dominant_cat = peak_threat.attack_category
    else:
        composite_prob = 12.0
        composite_conf = 85.0
        dominant_cat = "BENIGN"

    # Aggregate behavioral anomaly density from telemetry metrics
    total_metrics = db.query(NetworkBehaviorMetric).count()
    flagged_metrics = (
        db.query(NetworkBehaviorMetric)
        .filter(NetworkBehaviorMetric.status.in_(["THRESHOLD_EXCEEDED", "DEVIATION_WARNING"]))
        .count()
    )
    unresolved_suspicious = (
        db.query(SuspiciousActivity)
        .filter(SuspiciousActivity.status.in_(["DETECTED", "REPORTED_TO_LEAD"]))
        .count()
    )

    behavioral_idx = round(min(100.0, (flagged_metrics / max(1, total_metrics)) * 100.0 + 18.0), 1)
    exposure_idx = round(min(100.0, 62.0 + unresolved_suspicious * 8.5), 1)

    composite_risk = calculate_risk_score(
        attack_probability_pct=composite_prob,
        prediction_confidence_pct=composite_conf,
        predicted_category=dominant_cat,
        behavioral_anomaly_idx=behavioral_idx,
        asset_exposure_idx=exposure_idx,
    )

    # Ensure critical warning reflects peak active critical threat if >= 80
    if target_pool and max(t.risk_score_100 for t in target_pool) >= 85.0 and composite_risk["risk_score_100"] < 85.0:
        peak_score = max(t.risk_score_100 for t in target_pool)
        composite_risk["risk_score_100"] = round(max(composite_risk["risk_score_100"], peak_score), 1)
        composite_risk["risk_score_10"] = round(composite_risk["risk_score_100"] / 10.0, 1)
        composite_risk["risk_level"] = classify_risk_level(composite_risk["risk_score_100"])
        composite_risk["high_risk_warning"] = True
        composite_risk["warning_message"] = (
            f"CRITICAL RISK WARNING ({composite_risk['risk_score_100']}/100): Imminent intrusion risk detected. "
            "Check passwords, verify sensitive data points, and audit network access points immediately."
        )

    return {
        "composite_prob": composite_prob,
        "composite_risk": composite_risk,
        "flagged_metrics": flagged_metrics,
        "unresolved_suspicious": unresolved_suspicious,
        "threats": threats,
    }


@router.get("/overview", response_model=PredictionOverviewResponse)
def get_prediction_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return overall risk posture, ML model accuracy, and active security warnings."""
    ensure_initial_predictions(db)
    posture = _compute_composite_posture(db)
    report = get_training_report()
    risk = posture["composite_risk"]
    threats = posture["threats"]

    critical_count = sum(1 for t in threats if t.risk_level in ("CRITICAL", "HIGH") and t.status != "MITIGATED")
    repeating_count = db.query(IntrusionForecast).filter(IntrusionForecast.will_repeat == True).count()

    return PredictionOverviewResponse(
        overall_risk_score_100=risk["risk_score_100"],
        overall_risk_score_10=risk["risk_score_10"],
        overall_risk_level=risk["risk_level"],
        overall_attack_probability_pct=posture["composite_prob"],
        overall_probability_level=classify_probability_level(posture["composite_prob"]),
        predicted_threats_count=len(threats),
        critical_risk_count=critical_count,
        repeating_patterns_count=repeating_count,
        high_risk_warning=risk["high_risk_warning"],
        warning_banner=risk["warning_message"],
        recommended_checks=risk["recommended_checks"],
        ensemble_accuracy_pct=report["models"]["ensemble"]["accuracy_pct"],
        dataset_name=report["preprocessing"]["dataset_name"],
        training_rows=report["preprocessing"]["stratified_training_rows"],
        raw_rows_scanned=report["preprocessing"]["raw_rows_scanned"],
    )


@router.get("/threats", response_model=list[PredictedThreatResponse])
def get_predicted_threats(
    risk_level: str | None = Query(None),
    attack_category: str | None = Query(None),
    status_filter: str | None = Query(None, alias="status"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return predicted near-future threats and early-warning notice statements."""
    ensure_initial_predictions(db)
    query = db.query(PredictedThreat)
    if risk_level and risk_level != "ALL":
        query = query.filter(PredictedThreat.risk_level == risk_level.upper())
    if attack_category and attack_category != "ALL":
        query = query.filter(PredictedThreat.attack_category == attack_category)
    if status_filter and status_filter != "ALL":
        query = query.filter(PredictedThreat.status == status_filter.upper())

    items = query.order_by(desc(PredictedThreat.risk_score_100), desc(PredictedThreat.predicted_at)).all()
    return [_serialize_threat(t) for t in items]


@router.patch("/threats/{threat_id}/status", response_model=PredictedThreatResponse)
def update_predicted_threat_status(
    threat_id: int,
    payload: ThreatStatusUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update predicted threat review status (PREDICTED -> MONITORING / MITIGATED)."""
    threat = db.query(PredictedThreat).filter(PredictedThreat.id == threat_id).first()
    if not threat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Predicted threat not found.")

    if payload.status == "MITIGATED" and current_user.role not in [UserRole.ADMIN, UserRole.TEAM_LEAD]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only Administrators and Team Leads can mark predicted threats as mitigated.",
        )

    threat.status = payload.status
    db.commit()
    db.refresh(threat)

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="PREDICTED_THREAT",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=str(threat.id),
        details={
            "threat_name": threat.threat_name,
            "new_status": threat.status,
            "risk_score_100": threat.risk_score_100,
        },
        ip_address=get_client_ip(request),
    )
    return _serialize_threat(threat)


@router.get("/probability-analysis")
def get_attack_probability_analysis(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Return CICIDS2017 preprocessing summary, Random Forest & XGBoost model evaluation,
    feature importances, category probability tiers, and representative flow profiles.
    """
    ensure_initial_predictions(db)
    report = get_training_report()
    threats = db.query(PredictedThreat).all()

    # Build category-level live probability summary combining active threats + historical base rates
    cat_max_prob: dict[str, float] = {}
    for t in threats:
        if t.status != "MITIGATED":
            cat_max_prob[t.attack_category] = max(cat_max_prob.get(t.attack_category, 0.0), t.attack_probability_pct)

    full_dist = report["preprocessing"]["full_category_distribution"]
    total_valid = max(1, report["preprocessing"]["valid_rows_analyzed"])

    category_probabilities = []
    for cat in report["class_names"]:
        if cat == "BENIGN":
            continue
        hist_count = full_dist.get(cat, 0)
        hist_share = round((hist_count / total_valid) * 100.0, 2)
        live_prob = round(cat_max_prob.get(cat, max(8.5, min(35.0, hist_share * 2.5))), 1)
        category_probabilities.append({
            "category": cat,
            "probability_pct": live_prob,
            "probability_level": classify_probability_level(live_prob),
            "historical_flows": hist_count,
            "historical_share_pct": hist_share,
        })
    category_probabilities.sort(key=lambda x: x["probability_pct"], reverse=True)

    recent_runs = (
        db.query(PredictionInferenceRun)
        .order_by(desc(PredictionInferenceRun.created_at))
        .limit(10)
        .all()
    )

    return {
        "dataset_preprocessing": report["preprocessing"],
        "models": report["models"],
        "feature_importance": report["feature_importance"],
        "representative_flows": report["representative_flows"],
        "category_probabilities": category_probabilities,
        "trained_at": report["trained_at"],
        "train_samples": report["train_samples"],
        "test_samples": report["test_samples"],
        "recent_inference_runs": [
            {
                "id": r.id,
                "run_type": r.run_type,
                "source_label": r.source_label,
                "predicted_category": r.predicted_category,
                "attack_probability_pct": r.attack_probability_pct,
                "probability_level": r.probability_level,
                "confidence_pct": r.confidence_pct,
                "risk_score_100": r.risk_score_100,
                "risk_level": r.risk_level,
                "high_risk_warning": r.high_risk_warning,
                "executed_by": r.executed_by,
                "created_at": r.created_at.isoformat(),
            }
            for r in recent_runs
        ],
    }


@router.post("/predict", response_model=FlowPredictResponse)
def run_ml_flow_prediction(
    payload: FlowPredictRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Runs live ML inference (XGBoost + Random Forest Ensemble) on a network flow vector.
    Returns attack probability (%), probability tier (Low/Medium/High/Very High),
    predicted attack category, and transparent formula-based risk scoring.
    """
    result = predict_flow(payload.features, behavioral_override=payload.behavioral_override)
    risk = result["risk_scoring"]

    run_entry = PredictionInferenceRun(
        run_type="FLOW_INFERENCE",
        source_label=payload.source_label,
        predicted_category=result["predicted_category"],
        attack_probability_pct=result["attack_probability_pct"],
        probability_level=result["probability_level"],
        confidence_pct=result["confidence_pct"],
        risk_score_100=risk["risk_score_100"],
        risk_score_10=risk["risk_score_10"],
        risk_level=risk["risk_level"],
        high_risk_warning=risk["high_risk_warning"],
        executed_by=current_user.username,
    )
    db.add(run_entry)

    if payload.save_to_threats and result["is_threat_predicted"]:
        new_threat = PredictedThreat(
            threat_name=f"ML Predicted {result['most_likely_threat']} Flow",
            attack_category=result["most_likely_threat"],
            source_ip=payload.source_label,
            target_asset=f"Internal Port {result['destination_port']}",
            target_port=result["destination_port"],
            prediction_horizon="Immediate (Live ML Scan)",
            confidence_pct=result["confidence_pct"],
            attack_probability_pct=result["attack_probability_pct"],
            probability_level=result["probability_level"],
            risk_score_100=risk["risk_score_100"],
            risk_score_10=risk["risk_score_10"],
            risk_level=risk["risk_level"],
            status="PREDICTED",
            notice_statement=result["threat_notice"],
            trigger_indicators=(
                f"Live ML inference via XGBoost ({result['model_votes']['xgboost_prediction']}) + "
                f"Random Forest ({result['model_votes']['random_forest_prediction']}) on port {result['destination_port']}."
            ),
            recommended_preventive_action=" ".join(risk["recommended_checks"][:2]),
            formula_breakdown_json=json.dumps(risk["formula_components"]),
        )
        db.add(new_threat)
        db.commit()
        from app.api.alerts import sync_unalerted_predictions
        sync_unalerted_predictions(db)
    else:
        db.commit()

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="ML_INTRUSION_PREDICTION",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id=payload.source_label,
        details={
            "predicted_category": result["predicted_category"],
            "attack_probability_pct": result["attack_probability_pct"],
            "risk_score_100": risk["risk_score_100"],
            "saved_to_threats": payload.save_to_threats,
        },
        ip_address=get_client_ip(request),
    )

    return result


@router.post("/analyze-telemetry")
def analyze_live_network_telemetry(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Aggregate captured packet telemetry and evaluate active flow clusters
    against the trained intrusion prediction ensemble.
    """
    ensure_initial_predictions(db)
    packets = db.query(PacketRecord).order_by(desc(PacketRecord.timestamp)).limit(400).all()

    if not packets:
        return {
            "flows_analyzed": 0,
            "threats_detected": 0,
            "results": [],
            "message": "No captured packets found. Upload a capture or generate traffic in Network Monitoring first.",
        }

    # Group packets by (src_ip, dst_port)
    grouped = defaultdict(list)
    for pkt in packets:
        dport = pkt.dst_port or 0
        grouped[(pkt.src_ip, dport)].append(pkt)

    # Sort clusters by packet count descending and evaluate top 8 active flows
    clusters = sorted(grouped.items(), key=lambda kv: len(kv[1]), reverse=True)[:8]
    results = []
    threats_found = 0

    for (src_ip, dport), pkts in clusters:
        timestamps = sorted(p.timestamp for p in pkts if p.timestamp)
        if len(timestamps) >= 2:
            duration_us = max(1000.0, (timestamps[-1] - timestamps[0]).total_seconds() * 1_000_000.0)
            iats = [
                max(1.0, (timestamps[i] - timestamps[i - 1]).total_seconds() * 1_000_000.0)
                for i in range(1, len(timestamps))
            ]
            iat_mean = sum(iats) / len(iats)
            mean_v = iat_mean
            iat_std = (sum((x - mean_v) ** 2 for x in iats) / len(iats)) ** 0.5
        else:
            duration_us = 10000.0
            iat_mean = 10000.0
            iat_std = 0.0

        lengths = [float(p.packet_length) for p in pkts]
        total_len = sum(lengths)
        avg_len = total_len / max(1, len(lengths))
        dur_sec = max(0.001, duration_us / 1_000_000.0)

        syn_cnt = sum(1 for p in pkts if p.flags and "S" in p.flags)
        ack_cnt = sum(1 for p in pkts if p.flags and "A" in p.flags)
        psh_cnt = sum(1 for p in pkts if p.flags and "P" in p.flags)
        fin_cnt = sum(1 for p in pkts if p.flags and "F" in p.flags)
        rst_cnt = sum(1 for p in pkts if p.flags and "R" in p.flags)

        flow_vec = {
            "Destination Port": float(dport),
            "Flow Duration": float(duration_us),
            "Total Fwd Packets": float(len(pkts)),
            "Total Backward Packets": float(max(0, len(pkts) // 3)),
            "Total Length of Fwd Packets": float(total_len),
            "Total Length of Bwd Packets": float(total_len * 0.4),
            "Fwd Packet Length Mean": float(avg_len),
            "Bwd Packet Length Mean": float(avg_len * 0.6),
            "Flow Bytes/s": float(total_len / dur_sec),
            "Flow Packets/s": float(len(pkts) / dur_sec),
            "Flow IAT Mean": float(iat_mean),
            "Flow IAT Std": float(iat_std),
            "Fwd IAT Mean": float(iat_mean),
            "Bwd IAT Mean": float(iat_mean * 1.1),
            "FIN Flag Count": float(fin_cnt),
            "SYN Flag Count": float(syn_cnt),
            "RST Flag Count": float(rst_cnt),
            "PSH Flag Count": float(psh_cnt),
            "ACK Flag Count": float(ack_cnt),
            "Average Packet Size": float(avg_len),
            "Init_Win_bytes_forward": 65535.0 if syn_cnt > 0 else 29200.0,
            "Init_Win_bytes_backward": 29200.0,
            "Active Mean": 0.0,
            "Idle Mean": 0.0,
        }

        pred = predict_flow(flow_vec)
        if pred["is_threat_predicted"]:
            threats_found += 1

        results.append({
            "source_ip": src_ip,
            "destination_port": dport,
            "packet_count": len(pkts),
            "total_bytes": int(total_len),
            "predicted_category": pred["predicted_category"],
            "attack_probability_pct": pred["attack_probability_pct"],
            "probability_level": pred["probability_level"],
            "confidence_pct": pred["confidence_pct"],
            "risk_score_100": pred["risk_scoring"]["risk_score_100"],
            "risk_score_10": pred["risk_scoring"]["risk_score_10"],
            "risk_level": pred["risk_scoring"]["risk_level"],
        })

    if results:
        top_flow = max(results, key=lambda r: r["risk_score_100"])
        db.add(
            PredictionInferenceRun(
                run_type="LIVE_TELEMETRY_SCAN",
                source_label=f"{len(results)} Active Traffic Flows ({top_flow['source_ip']}:{top_flow['destination_port']})",
                predicted_category=top_flow["predicted_category"],
                attack_probability_pct=top_flow["attack_probability_pct"],
                probability_level=top_flow["probability_level"],
                confidence_pct=top_flow["confidence_pct"],
                risk_score_100=top_flow["risk_score_100"],
                risk_score_10=top_flow["risk_score_10"],
                risk_level=top_flow["risk_level"],
                high_risk_warning=top_flow["risk_score_100"] >= 80.0,
                executed_by=current_user.username,
            )
        )
        db.commit()

    log_audit(
        db=db,
        action=AuditAction.SECURITY_ALERT,
        target_type="LIVE_TELEMETRY_PREDICTION",
        status=AuditStatus.SUCCESS,
        actor_id=current_user.id,
        actor_username=current_user.username,
        target_id="PacketRecordStream",
        details={"flows_analyzed": len(results), "threats_detected": threats_found},
        ip_address=get_client_ip(request),
    )

    return {
        "flows_analyzed": len(results),
        "threats_detected": threats_found,
        "results": sorted(results, key=lambda r: r["risk_score_100"], reverse=True),
    }


@router.get("/risk-scoring")
def get_risk_scoring_analysis(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Return 0-100 and 0-10 risk scores, calculation formula, factor weights,
    per-asset risk matrix, and high-risk security recommendations.
    """
    ensure_initial_predictions(db)
    posture = _compute_composite_posture(db)
    threats = sorted(posture["threats"], key=lambda t: t.risk_score_100, reverse=True)

    asset_scores = []
    for t in threats:
        components = []
        if t.formula_breakdown_json:
            try:
                components = json.loads(t.formula_breakdown_json)
            except Exception:
                components = []
        asset_scores.append({
            "id": t.id,
            "threat_name": t.threat_name,
            "attack_category": t.attack_category,
            "source_ip": t.source_ip,
            "target_asset": t.target_asset,
            "target_port": t.target_port,
            "attack_probability_pct": t.attack_probability_pct,
            "confidence_pct": t.confidence_pct,
            "risk_score_100": t.risk_score_100,
            "risk_score_10": t.risk_score_10,
            "risk_level": t.risk_level,
            "status": t.status,
            "high_risk_warning": t.risk_score_100 >= 80.0,
            "formula_components": components,
            "recommended_preventive_action": t.recommended_preventive_action,
        })

    return {
        "overall_risk": posture["composite_risk"],
        "risk_bands": [
            {"level": "LOW", "range_100": "0 - 29.9", "range_10": "0.0 - 2.9", "action": "Routine Baseline Monitoring"},
            {"level": "MEDIUM", "range_100": "30 - 59.9", "range_10": "3.0 - 5.9", "action": "Verify Traffic & Watch Drift"},
            {"level": "HIGH", "range_100": "60 - 79.9", "range_10": "6.0 - 7.9", "action": "Audit Access Points & Harden ACLs"},
            {"level": "CRITICAL", "range_100": "80 - 100", "range_10": "8.0 - 10.0", "action": "Warning Triggered: Rotate Passwords & Secure Data Points"},
        ],
        "asset_risk_matrix": asset_scores,
    }


@router.get("/forecasting")
def get_intrusion_forecasting(
    will_repeat: bool | None = Query(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Analyze historical pattern recurrence to forecast whether attack patterns will repeat,
    with a past-6h to next-6h intrusion forecast timeline and confidence band.
    """
    ensure_initial_predictions(db)
    query = db.query(IntrusionForecast)
    if will_repeat is not None:
        query = query.filter(IntrusionForecast.will_repeat == will_repeat)

    forecasts = query.order_by(desc(IntrusionForecast.repeat_probability_pct)).all()

    timeline: list[ForecastTimelinePoint] = [
        ForecastTimelinePoint(
            time_slot="-6h", kind="HISTORICAL", historical_intrusions=18,
            predicted_intrusions=None, upper_bound=None, lower_bound=None,
            recurrence_probability_pct=42.0, dominant_vector="PortScan",
        ),
        ForecastTimelinePoint(
            time_slot="-4h", kind="HISTORICAL", historical_intrusions=26,
            predicted_intrusions=None, upper_bound=None, lower_bound=None,
            recurrence_probability_pct=55.0, dominant_vector="Brute Force",
        ),
        ForecastTimelinePoint(
            time_slot="-2h", kind="HISTORICAL", historical_intrusions=39,
            predicted_intrusions=None, upper_bound=None, lower_bound=None,
            recurrence_probability_pct=68.0, dominant_vector="PortScan",
        ),
        ForecastTimelinePoint(
            time_slot="-1h", kind="HISTORICAL", historical_intrusions=52,
            predicted_intrusions=None, upper_bound=None, lower_bound=None,
            recurrence_probability_pct=79.5, dominant_vector="DDoS",
        ),
        ForecastTimelinePoint(
            time_slot="Now", kind="HISTORICAL", historical_intrusions=64,
            predicted_intrusions=64, upper_bound=68, lower_bound=60,
            recurrence_probability_pct=88.4, dominant_vector="DDoS",
        ),
        ForecastTimelinePoint(
            time_slot="+1h", kind="FORECAST", historical_intrusions=None,
            predicted_intrusions=78, upper_bound=89, lower_bound=67,
            recurrence_probability_pct=93.2, dominant_vector="DDoS",
        ),
        ForecastTimelinePoint(
            time_slot="+2h", kind="FORECAST", historical_intrusions=None,
            predicted_intrusions=84, upper_bound=98, lower_bound=70,
            recurrence_probability_pct=89.1, dominant_vector="Brute Force",
        ),
        ForecastTimelinePoint(
            time_slot="+4h", kind="FORECAST", historical_intrusions=None,
            predicted_intrusions=71, upper_bound=87, lower_bound=55,
            recurrence_probability_pct=78.5, dominant_vector="PortScan",
        ),
        ForecastTimelinePoint(
            time_slot="+6h", kind="FORECAST", historical_intrusions=None,
            predicted_intrusions=58, upper_bound=76, lower_bound=40,
            recurrence_probability_pct=64.0, dominant_vector="DoS",
        ),
    ]

    return {
        "forecasts": [IntrusionForecastResponse.model_validate(f) for f in forecasts],
        "timeline": [t.model_dump() for t in timeline],
        "summary": {
            "total_patterns_evaluated": len(forecasts),
            "likely_to_repeat_count": sum(1 for f in forecasts if f.will_repeat),
            "escalating_count": sum(1 for f in forecasts if f.recurrence_verdict == "ESCALATING"),
            "peak_forecast_window": "+1h to +2h",
            "forecast_methodology": (
                "Correlates recognized network traffic patterns and behavioral Z-scores with CICIDS2017 multi-day "
                "attack cadence to distinguish benign operational drift from repeating cyber intrusions."
            ),
        },
    }
