
import logging
import smtplib

from datetime import datetime, timezone
from email.message import EmailMessage

from app.config import settings
from app.alerts.db_models import EmailDeliveryLog

logger = logging.getLogger(__name__)


def send_alert_email(db, alert):
    sender = settings.EMAIL_ADDRESS
    password = settings.EMAIL_APP_PASSWORD.replace(" ", "")
    smtp_server = settings.SMTP_SERVER
    smtp_port = settings.SMTP_PORT

    recipients = [
        email.strip()
        for email in settings.ALERT_RECIPIENTS.split(",")
        if email.strip()
    ]

    if not sender or not password or not recipients:
        logger.warning(
            "Email settings incomplete. Email not sent for alert %s.",
            alert.id
        )

        return {
            "sent": 0,
            "failed": 0,
            "message": "Email configuration incomplete."
        }

    subject = (
        f"[NetShield] {alert.severity} Security Alert - {alert.title}"
    )

    body = f"""
NETSHIELD - SECURITY ALERT

A potential network threat has been detected.

Alert ID: {alert.id}
Threat: {alert.title}
Severity: {alert.severity}
Risk Score: {alert.risk_score}
Attack Probability: {alert.attack_probability}

Source IP: {alert.source_ip or "Unknown"}
Destination IP: {alert.destination_ip or "Unknown"}
Protocol: {alert.protocol or "Unknown"}

Status: {alert.status}
Detection Time: {alert.created_at}

Description:
{alert.description or "No additional description available."}

Please log in to the NetShield Security Platform
to investigate and manage this alert.

This is an automated security notification.
"""

    sent_count = 0
    failed_count = 0

    for recipient in recipients:
        delivery_status = "Failed"
        error_message = None
        sent_at = None

        try:
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = sender
            message["To"] = recipient
            message.set_content(body)

            with smtplib.SMTP(
                smtp_server,
                smtp_port,
                timeout=20
            ) as smtp:

                smtp.ehlo()
                smtp.starttls()
                smtp.ehlo()
                smtp.login(sender, password)
                smtp.send_message(message)

            delivery_status = "Sent"
            sent_at = datetime.now(timezone.utc)
            sent_count += 1

        except Exception as error:
            error_message = str(error)[:2000]
            failed_count += 1

            logger.exception(
                "Could not send email to %s for alert %s",
                recipient,
                alert.id
            )

        # Record every delivery attempt.
        try:
            delivery_log = EmailDeliveryLog(
                alert_id=alert.id,
                recipient_email=recipient,
                subject=subject,
                status=delivery_status,
                error_message=error_message,
                sent_at=sent_at,
            )

            db.add(delivery_log)
            db.commit()

        except Exception:
            db.rollback()

            logger.exception(
                "Could not save email delivery log for alert %s",
                alert.id
            )

    return {
        "sent": sent_count,
        "failed": failed_count,
        "message": "Email notification processing completed."
    }
