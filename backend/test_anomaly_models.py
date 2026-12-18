from app.database import Base, SessionLocal, engine
from app import models
from app.monitoring import db_models as _module2  # registers capture_sessions
from app.anomaly import db_models as a
from sqlalchemy import inspect

Base.metadata.create_all(bind=engine)

names = inspect(engine).get_table_names()
for t in ("known_endpoints", "access_denials", "suspicious_reports"):
    assert t in names, f"table {t} was not created"
    print("table exists:", t)

db = SessionLocal()
try:
    user = db.query(models.User).first()
    team = db.query(models.Team).first()
    assert user is not None, "No user found. Run the backend seed first."

    report = a.SuspiciousReport(
        title="TEST report",
        description="Temporary row from the test script",
        category="port_sweep",
        source_ip="10.0.0.5",
        target_ip="10.0.0.9",
        risk_score=70,
        risk_level="high",
        evidence={"distinct_ports": 18},
        reported_by=user.id,
        assigned_team_id=team.id if team else None,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    back = db.get(a.SuspiciousReport, report.id)
    assert back.status == "pending"
    assert back.evidence["distinct_ports"] == 18
    print("report saved and read back, status =", back.status)

    db.delete(back)
    db.commit()
    print("test row removed")
finally:
    db.close()

print("ALL CHECKS PASSED")