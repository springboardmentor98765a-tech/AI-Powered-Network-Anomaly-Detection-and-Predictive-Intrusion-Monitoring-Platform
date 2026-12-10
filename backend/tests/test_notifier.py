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


def test_email_alerts_use_cooldown_and_skip_medium(monkeypatch):
    sent = []
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(settings, "SMTP_USER", "soc@example.com")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", "app-password")
    monkeypatch.setattr(settings, "ALERT_EMAIL_TO", "a@example.com, b@example.com")
    monkeypatch.setattr(settings, "ALERT_EMAIL_COOLDOWN_MINUTES", 15)
    monkeypatch.setattr(notifier, "_last_sent", {})
    monkeypatch.setattr(notifier, "send_email", lambda subject, body: sent.append(subject))
    # run the background delivery immediately so the test can check it
    monkeypatch.setattr(notifier.threading, "Thread",
                        lambda target, args, daemon: SimpleNamespace(start=lambda: target(*args)))

    notifier.notify(_alert(severity="Medium"))                 # Medium: never emailed
    notifier.notify(_alert(alert_id=1))                        # first Critical: emailed
    notifier.notify(_alert(alert_id=2))                        # same attacker + type: muted
    notifier.notify(_alert(alert_id=3, attack="PortScan"))     # different attack: emailed
    notifier.notify(_alert(alert_id=4, src="198.51.100.7"))    # different attacker: emailed

    assert len(sent) == 3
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
