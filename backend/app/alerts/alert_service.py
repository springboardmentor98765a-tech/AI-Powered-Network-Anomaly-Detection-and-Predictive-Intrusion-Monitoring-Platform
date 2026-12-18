
import hashlib
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.alerts.db_models import Alert
from app.monitoring.db_models import CapturedPacket
from app.prediction.live_features import build_live_flows
from app.prediction.model_service import predict_flow

logger = logging.getLogger(__name__)

ALERT_THRESHOLD = 60
DUPLICATE_WINDOW_MINUTES = 15


def get_severity(risk_score):
    if risk_score >= 90:
        return "Critical"
    elif risk_score >= 70:
        return "High"
    elif risk_score >= 40:
        return "Medium"
    return "Low"


def create_fingerprint(flow, risk_score):
    """
    Create a stable fingerprint for the same flow within
    a 15-minute window.
    """
    time_bucket = int(
        datetime.now(timezone.utc).timestamp()
        // (DUPLICATE_WINDOW_MINUTES * 60)
    )

    raw_value = (
        f"{flow['src_ip']}|"
        f"{flow['dst_ip']}|"
        f"{flow['transport']}|"
        f"{round(risk_score)}|"
        f"{time_bucket}"
    )

    return hashlib.sha256(
        raw_value.encode("utf-8")
    ).hexdigest()


def generate_alerts(db: Session, hours=1, limit=10000):
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    packets = (
        db.query(CapturedPacket)
        .filter(CapturedPacket.captured_at >= cutoff)
        .order_by(CapturedPacket.captured_at.desc())
        .limit(limit)
        .all()
    )

    packets.reverse()

    if not packets:
        return {
            "packets_analyzed": 0,
            "flows_analyzed": 0,
            "alerts_created": 0,
            "duplicates_skipped": 0,
            "created_alert_ids": [],
            "message": "No captured packets found in this time window.",
        }

    flows = build_live_flows(packets)

    created = 0
    duplicates = 0
    attacks_checked = 0
    created_alert_ids = []

    for flow in flows:
        try:
            prediction = predict_flow(flow["features"])

            if prediction["prediction"] != "Attack":
                continue

            attacks_checked += 1

            probability = float(
                prediction["attack_probability"]
            )

            risk_score = round(probability * 100, 2)

            if risk_score < ALERT_THRESHOLD:
                continue

            fingerprint = create_fingerprint(flow, risk_score)

            existing = (
                db.query(Alert)
                .filter(Alert.fingerprint == fingerprint)
                .first()
            )

            if existing:
                duplicates += 1
                continue

            severity = get_severity(risk_score)

            alert = Alert(
                source_ip=flow["src_ip"],
                destination_ip=flow["dst_ip"],
                protocol=flow["transport"],
                attack_probability=probability,
                risk_score=risk_score,
                severity=severity,
                status="New",
                title=f"{severity} network threat detected",
                description=(
                    "Module 4 predicted suspicious network activity. "
                    f"Source: {flow['src_ip']}, "
                    f"Destination: {flow['dst_ip']}, "
                    f"Protocol: {flow['transport']}, "
                    f"Risk score: {risk_score}."
                ),
                fingerprint=fingerprint,
            )

            try:
                db.add(alert)
                db.commit()
                db.refresh(alert)

                created += 1
                created_alert_ids.append(alert.id)

            except IntegrityError:
                db.rollback()
                duplicates += 1
                continue

            except Exception:
                db.rollback()
                logger.exception("Could not save generated alert")
                continue

        except Exception:
            logger.exception(
                "Error processing a predicted network flow"
            )
            continue

    return {
        "packets_analyzed": len(packets),
        "flows_analyzed": len(flows),
        "attacks_checked": attacks_checked,
        "alerts_created": created,
        "duplicates_skipped": duplicates,
        "created_alert_ids": created_alert_ids,
        "alert_threshold": ALERT_THRESHOLD,
        "message": "Alert generation completed successfully.",
    }
