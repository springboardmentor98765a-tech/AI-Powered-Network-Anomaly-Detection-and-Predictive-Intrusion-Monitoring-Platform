# NetShield AI — Shared test setup
"""
pytest loads this file BEFORE any test module, so these environment variables
are in place before ``app.config`` is imported. Without this, whichever test
module imported the app first decided the database, and the tests could write
into the real development database (``netshield.db``).
"""
import os
import shutil
import tempfile

_TEST_DIR = tempfile.mkdtemp(prefix="netshield-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_TEST_DIR, 'test_netshield.db')}"
os.environ["SIMULATOR_ENABLED"] = "false"
# Never send real Slack messages or emails from tests, even if backend/.env has them
for _key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "ALERT_EMAIL_TO", "SLACK_WEBHOOK_URL"):
    os.environ[_key] = ""
os.environ["LIVE_SENSOR_ENABLED"] = "false"
os.environ.setdefault("ENVIRONMENT", "development")


def pytest_sessionfinish(session, exitstatus):
    """Delete the throw-away test database after the whole run."""
    shutil.rmtree(_TEST_DIR, ignore_errors=True)
