# NetShield AI — Alert notification tests (no real email is sent)
import os
from types import SimpleNamespace

from app import config
from app.config import settings
from app.services import notifier


def _alert(src="203.0.113.9", attack="DDoS", severity="Critical", alert_id=1):
    return SimpleNamespace(id=alert_id, severity=severity, title="DDoS attack detected",
                           attack_type=attack, src_ip=src, dst_ip="10.0.1.10",
                           dst_port=80, risk_score=97)


def test_email_alerts_use_cooldown_and_cover_uploads_and_incidents(monkeypatch):
    sent = []
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(settings, "SMTP_USER", "soc@example.com")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "app-password")
    monkeypatch.setattr(settings, "ALERT_EMAIL_TO", "a@example.com, b@example.com")
    monkeypatch.setattr(settings, "ALERT_EMAIL_COOLDOWN_MINUTES", 15)
    monkeypatch.setattr(notifier, "_last_sent", {})
    monkeypatch.setattr(notifier, "_sent_times", [])
    monkeypatch.setattr(notifier, "send_email", lambda subject, body: sent.append(subject))
    # run the background delivery immediately so the test can check it
    monkeypatch.setattr(notifier.threading, "Thread",
                        lambda target, args, daemon: SimpleNamespace(start=lambda: target(*args)))

    notifier.notify(_alert(severity="Medium", attack="Botnet"))  # Medium: emailed
    notifier.notify(_alert(alert_id=1))                        # first Critical: emailed
    notifier.notify(_alert(alert_id=2))                        # same attacker + type: muted
    notifier.notify(_alert(alert_id=3, attack="PortScan"))     # different attack: emailed
    notifier.notify(_alert(alert_id=4, src="198.51.100.7"))    # different attacker: emailed

    assert len(sent) == 4

    monkeypatch.setattr(settings, "ALERT_EMAIL_MAX_PER_HOUR", 4)
    notifier.notify(_alert(alert_id=5, src="198.51.100.8"))    # over the hourly limit
    assert len(sent) == 4

    notifier.notify_upload("clean.csv", {})                    # no alerts: no email
    notifier.notify_upload("flows.csv", {"High": 2, "Medium": 1})
    notifier.notify_incident(SimpleNamespace(id=7, title="Port\nscan", severity="High", description=""), "krish", 2)
    assert sent[4:] == ["NetShield AI: 3 alerts found in flows.csv", "NetShield AI new incident #7: Port scan"]
    assert notifier._recipients() == ["a@example.com", "b@example.com"]


def test_backend_env_file_fills_missing_settings_only(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text('# comment\nNS_TEST_NEW="from file"\nNS_TEST_SET=from file\n', encoding="utf-8")
    monkeypatch.delenv("NS_TEST_NEW", raising=False)
    monkeypatch.setenv("NS_TEST_SET", "from shell")

    config._load_env_file(env_file)

    assert os.environ["NS_TEST_NEW"] == "from file"
    assert os.environ["NS_TEST_SET"] == "from shell"   # real environment wins
    monkeypatch.delenv("NS_TEST_NEW")


def test_gmail_app_password_spaces_and_verified_tls(monkeypatch):
    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout): pass
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def starttls(self, context): calls["verify"] = context.verify_mode
        def login(self, user, password): calls["password"] = password
        def send_message(self, msg): calls["to"] = msg["To"]

    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr(settings, "SMTP_USER", "soc@example.com")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "abcd efgh ijkl mnop")
    monkeypatch.setattr(settings, "ALERT_EMAIL_TO", "a@example.com")
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    notifier.send_email("s", "b")
    assert calls == {"verify": notifier.ssl.CERT_REQUIRED, "password": "abcdefghijklmnop",
                     "to": "a@example.com"}
