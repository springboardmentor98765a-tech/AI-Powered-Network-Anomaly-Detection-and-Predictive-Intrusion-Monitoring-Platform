# NetShield AI — Security notifications (console, Slack, email)
# Developed by Krish | SKK Projects
"""
High and Critical alerts are announced on every configured channel:
  - console: always
  - Slack:   when SLACK_WEBHOOK_URL is set
  - email:   when SMTP_HOST, SMTP_USER, SMTP_PASSWORD and ALERT_EMAIL_TO are set

Slack and email are sent in a background thread so detection never waits for a
mail server, and at most once per attacker + attack type every
ALERT_EMAIL_COOLDOWN_MINUTES so one attack does not flood the inbox.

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
_lock = threading.Lock()
_smtp_lock = threading.Lock()


def email_configured() -> bool:
    return bool(settings.SMTP_HOST and settings.SMTP_USER and settings.SMTP_PASSWORD
                and settings.ALERT_EMAIL_TO)


def _recipients() -> list[str]:
    return [a.strip() for a in settings.ALERT_EMAIL_TO.split(",") if a.strip()]


def send_email(subject: str, body: str) -> None:
    """Send one email. Raises on failure (callers decide how to report it)."""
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


def notify(alert) -> None:
    """Announce a High/Critical alert."""
    if alert.severity not in ("High", "Critical"):
        return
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
    threading.Thread(target=_deliver, args=(subject, text, body), daemon=True).start()


if __name__ == "__main__":
    # Quick self-check:  python -m app.services.notifier
    missing = [name for name in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "ALERT_EMAIL_TO")
               if not getattr(settings, name)]
    if missing:
        print("Email is not configured. Missing in backend/.env: " + ", ".join(missing))
        raise SystemExit(1)
    print(f"Sending a test email via {settings.SMTP_HOST}:{settings.SMTP_PORT} "
          f"to {', '.join(_recipients())} ...")
    try:
        send_email("NetShield AI test email",
                   "Email alerts are working. High and Critical alerts will arrive here.")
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
