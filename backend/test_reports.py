from app import models
from app.anomaly.db_models import AccessDenial, SuspiciousReport
from app.anomaly.errors import AnomalyError
from app.anomaly.reports import create_report, decide_report, list_reports, teams_for_reporting
from app.database import Base, SessionLocal, engine
from app.models import AuditLog, Role, Team, User

Base.metadata.create_all(bind=engine)
db = SessionLocal()

created_users, created_teams = [], []


def role(name):
    r = db.query(Role).filter_by(role_name=name).first()
    assert r is not None, f"Role '{name}' not found. Check your seeded role names."
    return r


def make_user(username, *role_names):
    u = User(name=f"T7 {username}", username=f"t7_{username}", email=f"t7_{username}@example.test",
             password_hash="x", status="active")
    u.roles = [role(n) for n in role_names]
    db.add(u)
    db.commit()
    db.refresh(u)
    created_users.append(u)
    return u


def expect(code, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except AnomalyError as err:
        assert err.code == code, f"expected {code}, got {err.code}"
        print("  rejected ->", err.code)
        return
    raise SystemExit(f"expected error {code} but the call succeeded")


try:
    assert db.query(User).filter(User.username.like("t7_%")).count() == 0, "leftover test users"

    analyst = make_user("analyst", "security_analyst")
    outsider = make_user("outsider", "security_analyst")
    lead = make_user("lead", "team_lead")
    dual = make_user("dual", "security_analyst", "team_lead")
    admin = make_user("admin", "administrator")

    team = Team(team_name="T7 Team")
    team.members = [analyst, lead, dual]
    empty = Team(team_name="T7 Empty")
    empty.members = [analyst]
    db.add_all([team, empty])
    db.commit()
    created_teams += [team, empty]

    # three findings from access denials (no real traffic needed)
    for endpoint, times in (("/test7/x", 3), ("/test7/y", 1), ("/test7/z", 1), ("/test7/w", 1)):
        for _ in range(times):
            db.add(AccessDenial(user_id=None, user_role="team_lead", client_ip="10.7.7.7",
                                endpoint=endpoint, method="GET", required_roles="administrator"))
    db.commit()
    FX, FY, FZ, FW = (f"access_denied:None:/test7/{c}" for c in "xyzw")

    print("1. Teams for the dropdown")
    options = {t["name"]: t for t in teams_for_reporting(db, analyst)}
    assert options["T7 Team"]["has_team_lead"] and not options["T7 Empty"]["has_team_lead"]
    assert [t["name"] for t in teams_for_reporting(db, outsider)] == []
    print("  analyst sees both teams; outsider sees none; empty team has no lead")

    print("2. Create rules")
    expect("no_team_lead", create_report, db, analyst, FX, empty.id, "Report title", "A long enough description")
    expect("not_team_member", create_report, db, outsider, FX, team.id, "Report title", "A long enough description")
    expect("forbidden", create_report, db, lead, FX, team.id, "Report title", "A long enough description")
    expect("finding_not_found", create_report, db, analyst, "access_denied:None:/nope", team.id,
           "Report title", "A long enough description")
    expect("invalid_title", create_report, db, analyst, FX, team.id, "abc", "A long enough description")

    rep = create_report(db, analyst, FX, team.id, "Repeated admin access attempts", "Three refused requests to an admin endpoint.")
    assert rep["status"] == "pending" and rep["risk_score"] == 35 and rep["risk_level"] == "medium"
    assert rep["evidence"]["score_factors"] and rep["assigned_team"]["name"] == "T7 Team"
    assert rep["reported_by"]["name"] == "T7 analyst" and rep["can_decide"] is False
    print("  created: pending, score 35 medium, evidence snapshot saved")
    expect("duplicate_report", create_report, db, analyst, FX, team.id, "Repeated admin access attempts",
           "Three refused requests to an admin endpoint.")

    print("3. Who sees what")
    assert any(r["id"] == rep["id"] for r in list_reports(db, analyst)["items"])
    seen_by_lead = next(r for r in list_reports(db, lead)["items"] if r["id"] == rep["id"])
    assert seen_by_lead["can_decide"] is True
    assert not any(r["id"] == rep["id"] for r in list_reports(db, outsider)["items"])
    assert any(r["id"] == rep["id"] for r in list_reports(db, admin)["items"])
    print("  analyst sees own, lead sees and can decide, outsider sees nothing, admin sees all")

    print("4. Decide rules")
    expect("forbidden", decide_report, db, outsider, rep["id"], "dismissed", "not my team at all")
    expect("note_required", decide_report, db, lead, rep["id"], "dismissed", "")
    expect("invalid_decision", decide_report, db, lead, rep["id"], "ignore", "x")
    done = decide_report(db, lead, rep["id"], "dismissed", "Known maintenance account, expected.")
    assert done["status"] == "dismissed" and done["decided_by"]["name"] == "T7 lead" and done["decision_note"]
    expect("already_decided", decide_report, db, lead, rep["id"], "action_taken", "")
    print("  dismissed by lead with a reason; a second decision is refused")

    rep2 = create_report(db, analyst, FY, team.id, "Single denied request", "One refused request, probably a mistake.")
    done2 = decide_report(db, lead, rep2["id"], "action_taken", "")
    assert done2["status"] == "action_taken" and done2["decision_note"] is None
    print("  take action works without a note")

    print("5. Own report and administrator override")
    rep3 = create_report(db, dual, FZ, team.id, "Dual role report", "Created by someone who is also a team lead.")
    expect("cannot_decide_own_report", decide_report, db, dual, rep3["id"], "action_taken", "")
    done3 = decide_report(db, admin, rep3["id"], "action_taken", "Administrator handled it.")
    assert done3["status"] == "action_taken" and done3["decided_by"]["name"] == "T7 admin"
    print("  own report refused; administrator can decide")

    print("6. Summary counts and audit log")
    summary = list_reports(db, admin)["summary"]
    assert summary["pending"] >= 0 and summary["total"] == sum(summary[s] for s in ("pending", "action_taken", "dismissed"))
    assert db.query(AuditLog).filter(AuditLog.action == "REPORT_SUSPICIOUS_ACTIVITY",
                                     AuditLog.actor_user_id == analyst.id).count() == 2
    assert db.query(AuditLog).filter(AuditLog.action == "REPORT_DISMISSED",
                                     AuditLog.actor_user_id == lead.id).count() == 1
    print("  summary consistent:", summary)
    print("  audit entries written")

    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    ids = [u.id for u in created_users]
    db.query(SuspiciousReport).filter(SuspiciousReport.finding_id.like("access_denied:None:/test7/%")).delete(synchronize_session=False)
    db.query(AccessDenial).filter(AccessDenial.endpoint.like("/test7/%")).delete(synchronize_session=False)
    if ids:
        db.query(AuditLog).filter(AuditLog.actor_user_id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    for t in created_teams:
        db.delete(db.merge(t))
    for u in created_users:
        db.delete(db.merge(u))
    db.commit()
    db.close()