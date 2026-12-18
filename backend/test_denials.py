from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app import models  # noqa: F401
import app.anomaly.denials as denials
from app.anomaly.classification import classify_findings
from app.anomaly.db_models import AccessDenial
from app.database import Base, SessionLocal, engine
from app.dependencies import get_current_user, require_roles

Base.metadata.create_all(bind=engine)

current = {"roles": ["team_lead"]}


def fake_user():
    return SimpleNamespace(id=None, roles=[SimpleNamespace(role_name=r) for r in current["roles"]])


app = FastAPI()
app.dependency_overrides[get_current_user] = fake_user


@app.get("/test/admin-only")
def admin_only(user=Depends(require_roles("administrator"))):
    return {"ok": True}


@app.get("/test/flood")
def flood(user=Depends(require_roles("administrator"))):
    return {"ok": True}


client = TestClient(app)
db = SessionLocal()


def count(endpoint):
    db.expire_all()
    return db.query(AccessDenial).filter(AccessDenial.endpoint == endpoint).count()


try:
    assert count("/test/admin-only") == 0, "leftover rows from an earlier run"

    # 1. an allowed role is NOT recorded
    current["roles"] = ["administrator"]
    assert client.get("/test/admin-only").status_code == 200
    assert count("/test/admin-only") == 0
    print("Allowed request: 200 and nothing recorded")

    # 2. a refused role IS recorded
    current["roles"] = ["team_lead"]
    for _ in range(2):
        assert client.get("/test/admin-only?token=secret123").status_code == 403
    assert count("/test/admin-only") == 2
    row = db.query(AccessDenial).filter_by(endpoint="/test/admin-only").first()
    assert row.user_role == "team_lead" and row.required_roles == "administrator"
    assert row.client_ip == "testclient" and row.method == "GET"
    assert "secret123" not in row.endpoint, "query string must not be stored"
    print("Refused request: 403 and recorded (role, required roles, IP; query string not stored)")

    # 3. the grouped table
    table = denials.access_attempts(db, hours=1)
    item = next(i for i in table["items"] if i["protected_endpoint"] == "/test/admin-only")
    assert item["attempts"] == 2 and item["likely_mistake"] is False
    print("Attempts table OK:", item["actor_role"], "->", item["protected_endpoint"], item["attempts"], "attempts")

    # 4. it feeds the classification from Step 5
    findings = classify_findings(db, hours=1, limit=500)["findings"]
    f = next(x for x in findings if x["evidence"].get("endpoint") == "/test/admin-only")
    assert f["category"] == "access_denied" and f["risk_score"] == 22 and f["risk_level"] == "low"
    print("Classification OK: 2 denials ->", f["risk_score"], f["risk_level"], f["classification"])

    # 5. flood guard
    now = datetime.now(timezone.utc)
    db.add_all([AccessDenial(user_id=None, user_role="team_lead", client_ip="x",
                             endpoint="/test/flood", method="GET", required_roles="administrator",
                             occurred_at=now) for _ in range(100)])
    db.commit()
    assert client.get("/test/flood").status_code == 403
    assert count("/test/flood") == 100
    print("Flood guard OK: still 100 rows, request still got 403")

    # 6. a failing logger must not break the 403
    original = denials.AccessDenial

    def boom(**kwargs):
        raise RuntimeError("simulated database failure")

    denials.AccessDenial = boom
    try:
        assert client.get("/test/admin-only").status_code == 403
    finally:
        denials.AccessDenial = original
    print("Failure safety OK: logging error did not change the 403")

    # 7. purge keeps recent rows
    db.add(AccessDenial(user_id=None, endpoint="/test/old", method="GET",
                        occurred_at=now - timedelta(days=40)))
    db.commit()
    assert denials.purge_old_denials(db) >= 1
    assert count("/test/old") == 0 and count("/test/admin-only") == 2
    print("Purge OK: 40-day-old row removed, recent rows kept")

    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    db.query(AccessDenial).filter(AccessDenial.endpoint.like("/test/%")).delete(synchronize_session=False)
    db.commit()
    db.close()