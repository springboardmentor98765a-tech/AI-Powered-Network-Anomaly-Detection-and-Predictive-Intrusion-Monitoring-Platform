"""Module 5: persist model-driven security incidents and deliver notifications."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from dotenv import dotenv_values

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db.session import SessionLocal
from app.models import AlertNotification, AuditLog, Role, SecurityAlert, User, utc_now
from app.services.intrusion_prediction import build_prediction_analysis, get_model_status

MIN_SCORE = 1
MAX_DELIVERY_ATTEMPTS = 5
logger = logging.getLogger(__name__)
REPO_ROOT = Path(__file__).resolve().parents[3]


def _config(name: str, default: str | None = None) -> str | None:
    return os.getenv(name) or dotenv_values(REPO_ROOT / "backend" / ".env").get(name) or default


def priority_for(score: int) -> str:
    return "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"


def provider_status() -> dict:
    return {
        "email_configured": bool(_config("SMTP_HOST") and _config("SMTP_FROM") and _config("SMTP_USER") and _config("SMTP_PASSWORD")),
        "sms_configured": bool(_config("TWILIO_ACCOUNT_SID") and _config("TWILIO_AUTH_TOKEN") and _config("TWILIO_FROM_NUMBER")),
        "email_provider": "SMTP",
        "sms_provider": "Twilio",
    }


def _fingerprint(flow: dict) -> str:
    endpoints = sorted([
        (flow.get("source_ip"), flow.get("source_port")),
        (flow.get("destination_ip"), flow.get("destination_port")),
    ], key=lambda endpoint: (endpoint[0] or "", endpoint[1] or 0))
    parts = [*endpoints, flow.get("protocol_code")]
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def _queue_notifications(db: Session, alert: SecurityAlert) -> None:
    # The demo sends email only for high-priority incidents. Low/medium alerts
    # remain visible in the app without generating inbox noise.
    if alert.priority != "HIGH":
        return
    roles = db.scalars(select(Role).where(Role.role_name.in_(("Administrator", "Security Analyst", "Team Lead / Supervisor")))).all()
    users = db.scalars(select(User).options(selectinload(User.roles)).where(User.status == "active", User.alerts_enabled.is_(True))).all()
    eligible = {role.id for role in roles}
    for user in users:
        if not any(role.id in eligible for role in user.roles):
            continue
        if user.alert_channel != "EMAIL":
            continue
        db.add(AlertNotification(alert_id=alert.id, user_id=user.id, generation=alert.notification_generation, channel="EMAIL", next_attempt_at=utc_now()))


def scan_predictions(db: Session) -> int:
    """Convert scored live flows into deduplicated incident records."""
    if get_model_status().get("status") != "TRAINED":
        return 0
    analysis = build_prediction_analysis(db, 15)
    now = utc_now()
    created = 0
    for flow in analysis.get("predictions", []):
        score = flow.get("risk_score")
        if score is None or score < MIN_SCORE:
            continue
        fingerprint = _fingerprint(flow)
        priority = priority_for(score)
        alert = db.scalar(select(SecurityAlert).where(SecurityAlert.fingerprint == fingerprint).with_for_update())
        new_incident = alert is None
        if new_incident:
            alert = SecurityAlert(
                fingerprint=fingerprint,
                title=f"{priority.title()} predicted threat · {flow.get('source_ip') or 'Unknown source'}",
                reason=f"Module 4 estimated {flow.get('attack_probability')}% attack probability (risk score {score}/100). Review the source and destination and verify access points and credentials for high scores.",
                risk_score=score,
                priority=priority,
                source_ip=flow.get("source_ip"), destination_ip=flow.get("destination_ip"),
                source_port=flow.get("source_port"), destination_port=flow.get("destination_port"),
                protocol=flow.get("protocol") or flow.get("protocol_code"),
                packet_count=int(flow.get("packet_count") or 0), total_bytes=int(flow.get("total_bytes") or 0),
                evidence={"attack_probability": flow.get("attack_probability"), "repeat_probability": flow.get("repeat_probability"), "model_status": "TRAINED"},
                status="OPEN", first_seen=now, last_seen=now,
            )
            db.add(alert)
            db.flush()
            created += 1
        else:
            prior_priority = alert.priority
            was_completed = alert.status == "COMPLETED"
            alert.risk_score = score
            alert.priority = priority
            alert.title = f"{priority.title()} predicted threat · {flow.get('source_ip') or 'Unknown source'}"
            alert.reason = f"Module 4 estimated {flow.get('attack_probability')}% attack probability (risk score {score}/100). Review the source and destination and verify access points and credentials for high scores."
            alert.packet_count = int(flow.get("packet_count") or 0)
            alert.total_bytes = int(flow.get("total_bytes") or 0)
            alert.evidence = {"attack_probability": flow.get("attack_probability"), "repeat_probability": flow.get("repeat_probability"), "model_status": "TRAINED"}
            alert.last_seen = now
            alert.occurrence_count += 1
            if was_completed:
                alert.status = "OPEN"
            if was_completed or (priority == "HIGH" and prior_priority != "HIGH"):
                alert.notification_generation += 1
                db.flush()
                _queue_notifications(db, alert)
        if new_incident:
            db.flush()
            _queue_notifications(db, alert)
    db.commit()
    return created


def _send_email(recipient: str, subject: str, body: str) -> None:
    host = _config("SMTP_HOST")
    sender = _config("SMTP_FROM")
    username = _config("SMTP_USER")
    password = _config("SMTP_PASSWORD")
    if not all((host, sender, username, password)):
        raise RuntimeError("Email delivery is not configured.")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    port = int(_config("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.starttls()
        smtp.login(username, password)
        smtp.send_message(message)


def _send_sms(recipient: str, body: str) -> None:
    sid, token, sender = _config("TWILIO_ACCOUNT_SID"), _config("TWILIO_AUTH_TOKEN"), _config("TWILIO_FROM_NUMBER")
    if not all((sid, token, sender)):
        raise RuntimeError("SMS delivery is not configured.")
    payload = urlencode({"To": recipient, "From": sender, "Body": body}).encode()
    auth = (sid + ":" + token).encode("utf-8")
    import base64
    request = Request(
        f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
        data=payload,
        headers={"Authorization": "Basic " + base64.b64encode(auth).decode(), "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urlopen(request, timeout=15) as response:
        if response.status >= 300:
            raise RuntimeError("SMS provider rejected the request.")


def deliver_pending(db: Session, limit: int = 500) -> int:
    events = db.scalars(
        select(AlertNotification).where(
            AlertNotification.status.in_(("PENDING", "RETRY")),
            AlertNotification.next_attempt_at <= utc_now(),
        ).order_by(AlertNotification.id).limit(limit).with_for_update(skip_locked=True)
    ).all()
    grouped: dict[int, tuple[User, list[tuple[AlertNotification, SecurityAlert]]]] = {}
    for event in events:
        user = db.get(User, event.user_id)
        alert = db.get(SecurityAlert, event.alert_id)
        if (
            not user or not alert or not user.alerts_enabled
            or user.alert_channel != "EMAIL"
            or event.channel != "EMAIL"
            or alert.priority != "HIGH"
            or event.generation != alert.notification_generation
        ):
            event.status = "SKIPPED"
            continue
        if not user.email:
            event.status = "FAILED"
            event.last_error = "No email recipient is configured."
            continue
        if user.id not in grouped:
            grouped[user.id] = (user, [])
        grouped[user.id][1].append((event, alert))

    delivered = 0
    for user, batch in grouped.values():
        # One digest email per recipient per worker scan, containing all newly
        # queued high-priority incidents instead of one email per flow.
        batch.sort(key=lambda pair: pair[1].risk_score, reverse=True)
        lines = [f"NetShield AI detected {len(batch)} new high-priority threat(s):", ""]
        for event, alert in batch[:25]:
            lines.extend([
                f"Incident #{alert.id} · Risk {alert.risk_score}/100",
                f"{alert.source_ip or 'unknown'} → {alert.destination_ip or 'unknown'}",
                alert.reason,
                "",
            ])
        if len(batch) > 25:
            lines.append(f"{len(batch) - 25} more high-priority incidents are listed in Alert Management.")
        subject = f"NetShield AI: {len(batch)} high-priority threat(s)"
        try:
            _send_email(user.email, subject, "\n".join(lines))
            for event, _alert in batch:
                event.status = "SENT"
                event.sent_at = utc_now()
                event.last_error = None
            delivered += 1
        except Exception as exc:
            retry_at = utc_now()
            for event, _alert in batch:
                event.attempt_count += 1
                event.last_error = str(exc)[:240]
                if event.attempt_count >= MAX_DELIVERY_ATTEMPTS:
                    event.status = "FAILED"
                else:
                    event.status = "RETRY"
                    event.next_attempt_at = retry_at + timedelta(seconds=min(3600, 30 * (2 ** event.attempt_count)))
    db.commit()
    return delivered


def worker_loop(stop_event) -> None:
    interval = max(15, int(_config("ALERT_SCAN_INTERVAL_SECONDS", "30")))
    while not stop_event.is_set():
        db = SessionLocal()
        try:
            scan_predictions(db)
            deliver_pending(db)
        except Exception:
            db.rollback()
            logger.exception("Module 5 alert worker iteration failed")
        finally:
            db.close()
        stop_event.wait(interval)
