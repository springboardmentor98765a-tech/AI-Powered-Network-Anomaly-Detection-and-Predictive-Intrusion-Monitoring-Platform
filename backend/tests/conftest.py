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
# Never send real Slack messages or emails from tests, even if backend/.env has them
for _key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "ALERT_EMAIL_TO", "SLACK_WEBHOOK_URL"):
    os.environ[_key] = ""
os.environ["LIVE_SENSOR_ENABLED"] = "false"
os.environ.setdefault("ENVIRONMENT", "development")
# A small feed of documentation-only addresses (RFC 5737), so no real address is called bad
os.environ["THREAT_FEED_PATH"] = os.path.join(_TEST_DIR, "threat_feed.csv")
with open(os.environ["THREAT_FEED_PATH"], "w", encoding="utf-8") as _feed:
    _feed.write("ip,tag,country\n203.0.113.45,Known scanner,ZZ\nnot-an-ip,ignored,ZZ\n")

import pytest  # noqa: E402

# Accounts exist only in the temporary test database
TEST_USERS = {"admin": "admin-test-pass", "analyst": "analyst-test-pass", "viewer": "viewer-test-pass"}


@pytest.fixture(scope="session", autouse=True)
def test_users():
    from app import models
    from app.auth import hash_password
    from app.database import Base, SessionLocal, engine

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        for role, password in TEST_USERS.items():
            db.add(models.User(username=role, email=f"{role}@example.test", full_name=role.title(), role=role,
                               hashed_password=hash_password(password)))
        db.commit()
    finally:
        db.close()


def pytest_sessionfinish(session, exitstatus):
    """Delete the throw-away test database after the whole run."""
    shutil.rmtree(_TEST_DIR, ignore_errors=True)
