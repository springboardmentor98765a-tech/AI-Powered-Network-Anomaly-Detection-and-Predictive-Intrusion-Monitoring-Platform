# NetShield AI — Security notifications (console, Slack, email)
# Developed by Krish | SKK Projects
"""
Live alerts, uploads that contain alerts, and new incidents are announced on
every configured channel:
  - console: always
  - Slack:   when SLACK_WEBHOOK_URL is set
  - email:   when SMTP_HOST, SMTP_USER, SMTP_PASSWORD and ALERT_EMAIL_TO are set,
             or BREVO_API_KEY, ALERT_EMAIL_FROM and ALERT_EMAIL_TO (hosts that block SMTP)

Slack and email are sent in a background thread so detection never waits for a
mail server, and at most once per attacker + attack type every
ALERT_EMAIL_COOLDOWN_MINUTES (and ALERT_EMAIL_MAX_PER_HOUR in total) so one attack
does not flood the inbox. An uploaded file sends one summary, not one email per alert.

Check your email settings:  python -m app.services.notifier
"""
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage

import certifi
import httpx

from app.config import settings

_last_sent: dict[tuple[str, str], float] = {}
_sent_times: list[float] = []  # live-alert emails in the last hour
_lock = threading.Lock()
_smtp_lock = threading.Lock()


def email_configured() -> bool:
    return not _missing_settings()


def _missing_settings() -> list[str]:
    names = (("BREVO_API_KEY", "ALERT_EMAIL_FROM", "ALERT_EMAIL_TO") if settings.BREVO_API_KEY
             else ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "ALERT_EMAIL_TO"))
    return [name for name in names if not getattr(settings, name)]


def _recipients() -> list[str]:
    return [a.strip() for a in settings.ALERT_EMAIL_TO.split(",") if a.strip()]


def _send_with_brevo(subject: str, body: str) -> None:
    response = httpx.post(
        "https://api.brevo.com/v3/smtp/email", timeout=15,
        headers={"api-key": settings.BREVO_API_KEY},
        json={"sender": {"name": "NetShield AI", "email": settings.ALERT_EMAIL_FROM},
              "to": [{"email": address} for address in _recipients()],
              "subject": subject, "textContent": body})
    if response.is_error:  # Brevo explains the problem, for example an unverified sender
        raise RuntimeError(f"Brevo answered {response.status_code}: {response.text[:300]}")


def send_email(subject: str, body: str) -> None:
    """Send one email. Raises on failure (callers decide how to report it)."""
    if settings.BREVO_API_KEY:
        _send_with_brevo(subject, body)
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.SMTP_USER
    msg["To"] = ", ".join(_recipients())
    msg.set_content(body)
    # Google shows App Passwords as "abcd efgh ijkl mnop"; the spaces are not part of it
    password = settings.SMTP_PASSWORD
    if settings.SMTP_HOST.lower() == "smtp.gmail.com":
        password = "".join(password.split())
    context = ssl.create_default_context(cafile=certifi.where())  # check the server's identity

    with _smtp_lock:  # one connection at a time: mail servers drop bursts of logins
        if settings.SMTP_PORT == 465:  # SSL port
            smtp = smtplib.SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15,
                                    context=context)
        else:  # 587 / STARTTLS (Gmail, Outlook)
            smtp = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15)
        with smtp:
            if settings.SMTP_PORT != 465:
                smtp.starttls(context=context)
            smtp.login(settings.SMTP_USER, password)
            smtp.send_message(msg)


def _allowed_now(key: tuple[str, str]) -> bool:
    """Cooldown: True if this attacker + attack type has not been announced recently."""
    cooldown = max(0, settings.ALERT_EMAIL_COOLDOWN_MINUTES) * 60
    now = time.monotonic()
    with _lock:
        last = _last_sent.get(key)
        if last is not None and now - last < cooldown:
            return False
        _sent_times[:] = [sent for sent in _sent_times if now - sent < 3600]
        if len(_sent_times) >= settings.ALERT_EMAIL_MAX_PER_HOUR:
            print("[notifier] Hourly email limit reached; see the Alerts page.")
            return False
        _sent_times.append(now)
        _last_sent[key] = now
        return True


def _deliver(subject: str, text: str, body: str) -> None:
    if settings.SLACK_WEBHOOK_URL:
        try:
            httpx.post(settings.SLACK_WEBHOOK_URL, json={"text": text}, timeout=5)
        except httpx.HTTPError as exc:
            print(f"[notifier] Slack failed: {exc}")
    if email_configured():
        try:
            send_email(subject, body)
            print(f"[notifier] Email sent to {', '.join(_recipients())}")
        except Exception as exc:  # never let email problems crash detection
            print(f"[notifier] Email failed: {exc}")


def _send_in_background(subject: str, text: str, body: str) -> None:
    if settings.SLACK_WEBHOOK_URL or email_configured():
        subject = " ".join(subject.split())  # an email subject must be one line
        threading.Thread(target=_deliver, args=(subject, text, body), daemon=True).start()


def notify_upload(filename: str, severities: dict[str, int]) -> None:
    """One summary for an uploaded file that produced alerts."""
    total = sum(severities.values())
    if not total:
        return
    text = f"[NetShield AI] {total} alerts found in {filename}"
    print(text)
    lines = [f"{level + ':':<10}{severities.get(level, 0)}" for level in ("Critical", "High", "Medium")]
    _send_in_background(f"NetShield AI: {total} alerts found in {filename}", text, "\n".join([
        f"NetShield AI checked the uploaded file {filename} and created {total} alerts.",
        "", *lines, "", "Open the Alerts page in NetShield AI to review them."]))


def notify_incident(incident, created_by: str, alert_count: int) -> None:
    """Announce a new incident."""
    text = f"[NetShield AI] New {incident.severity} incident #{incident.id}: {incident.title}"
    print(text)
    _send_in_background(f"NetShield AI new incident #{incident.id}: {incident.title}", text, "\n".join([
        "A new security incident was created in NetShield AI.",
        "",
        f"Incident ID:    #{incident.id}",
        f"Title:          {incident.title}",
        f"Severity:       {incident.severity}",
        f"Created by:     {created_by}",
        f"Linked alerts:  {alert_count}",
        f"Description:    {incident.description or '-'}",
        "", "Open the Incidents page in NetShield AI to follow it."]))


def notify(alert) -> None:
    """Announce a live alert (Medium, High or Critical)."""
    text = (f"[NetShield AI] {alert.severity} alert #{alert.id}: {alert.title} "
            f"| {alert.src_ip} -> {alert.dst_ip}:{alert.dst_port} | risk {alert.risk_score}/100")
    print(text)  # console is always on

    if not (settings.SLACK_WEBHOOK_URL or email_configured()):
        return
    if not _allowed_now((str(alert.src_ip), str(alert.attack_type))):
        return  # same attack was announced a few minutes ago

    subject = f"NetShield AI {alert.severity} alert: {alert.title} from {alert.src_ip}"
    body = "\n".join([
        f"NetShield AI detected a {alert.severity} security alert.",
        "",
        f"Alert ID:     #{alert.id}",
        f"Attack type:  {alert.attack_type}",
        f"Severity:     {alert.severity}",
        f"Risk score:   {alert.risk_score}/100",
        f"Attacker:     {alert.src_ip}",
        f"Target:       {alert.dst_ip}:{alert.dst_port}",
        "",
        "Open the Alerts page in NetShield AI to acknowledge or escalate it.",
        f"(Repeats of this attack from the same IP are muted for "
        f"{settings.ALERT_EMAIL_COOLDOWN_MINUTES} minutes.)",
    ])
    _send_in_background(subject, text, body)


if __name__ == "__main__":
    # Quick self-check:  python -m app.services.notifier
    missing = _missing_settings()
    if missing:
        print("Email is not configured. Missing in backend/.env: " + ", ".join(missing))
        raise SystemExit(1)
    service = "Brevo" if settings.BREVO_API_KEY else f"{settings.SMTP_HOST}:{settings.SMTP_PORT}"
    print(f"Sending a test email via {service} "
          f"to {', '.join(_recipients())} ...")
    try:
        send_email("NetShield AI test email",
                   "Email alerts are working. Alerts and new incidents will arrive here.")
    except smtplib.SMTPAuthenticationError:
        print("Login failed. For Gmail, SMTP_PASSWORD must be a 16-letter App Password, "
              "not your normal password.")
        raise SystemExit(1)
    except smtplib.SMTPServerDisconnected:
        print("The mail server closed the connection. For Gmail: create a new App Password, put it "
              "in SMTP_PASSWORD, wait a few minutes and try again.")
        raise SystemExit(1)
    except Exception as exc:
        print(f"Sending failed: {exc}")
        raise SystemExit(1)
    print("Sent. Check the inbox (and the spam folder).")
