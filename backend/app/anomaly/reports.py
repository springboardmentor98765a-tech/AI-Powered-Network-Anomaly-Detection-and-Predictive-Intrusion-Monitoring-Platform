from datetime import datetime, timezone
from typing import Iterable, List, Optional

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.anomaly.classification import classify_findings
from app.anomaly.db_models import SuspiciousReport as R
from app.anomaly.errors import AnomalyError
from app.audit import log_action
from app.models import Team, User

ROLE_ADMIN = "administrator"
ROLE_ANALYST = "security_analyst"
ROLE_LEAD = "team_lead"

STATUSES = ("pending", "action_taken", "dismissed")
DECISIONS = ("action_taken", "dismissed")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    value = _aware(value)
    return value.isoformat() if value else None


def _roles(user: User) -> set:
    return {r.role_name for r in user.roles}


def _team_ids(user: User) -> set:
    return {t.id for t in user.teams}


def _team_leads(team: Team) -> List[User]:
    return [m for m in team.members if ROLE_LEAD in _roles(m) and m.status == "active"]


# ------------------------------------------------------------ permissions

def _can_decide(actor: User, report: R) -> bool:
    if report.status != "pending":
        return False
    if report.reported_by == actor.id:
        return False                                   # nobody decides their own report
    roles = _roles(actor)
    if ROLE_ADMIN in roles:
        return True
    return (
        ROLE_LEAD in roles
        and report.assigned_team_id is not None
        and report.assigned_team_id in _team_ids(actor)
    )


def _visible_condition(actor: User):
    roles = _roles(actor)
    if ROLE_ADMIN in roles:
        return None                                    # sees everything
    conditions = [R.reported_by == actor.id]
    if ROLE_LEAD in roles and _team_ids(actor):
        conditions.append(R.assigned_team_id.in_(_team_ids(actor)))
    return or_(*conditions)


# ------------------------------------------------------------ output

def _names(db: Session, user_ids: Iterable[int]) -> dict:
    ids = {i for i in user_ids if i is not None}
    if not ids:
        return {}
    users = db.execute(select(User).where(User.id.in_(ids))).scalars().all()
    return {u.id: u.name for u in users}


def _team_names(db: Session, team_ids: Iterable[int]) -> dict:
    ids = {i for i in team_ids if i is not None}
    if not ids:
        return {}
    teams = db.execute(select(Team).where(Team.id.in_(ids))).scalars().all()
    return {t.id: t.team_name for t in teams}


def _serialize(report: R, actor: User, users: dict, teams: dict) -> dict:
    return {
        "id": report.id,
        "finding_id": report.finding_id,
        "title": report.title,
        "description": report.description,
        "category": report.category,
        "source_ip": report.source_ip,
        "target_ip": report.target_ip,
        "risk_score": report.risk_score,
        "risk_level": report.risk_level,
        "evidence": report.evidence,
        "status": report.status,
        "reported_by": {"id": report.reported_by, "name": users.get(report.reported_by)},
        "assigned_team": {"id": report.assigned_team_id, "name": teams.get(report.assigned_team_id)},
        "decided_by": {"id": report.decided_by, "name": users.get(report.decided_by)},
        "decided_at": _iso(report.decided_at),
        "decision_note": report.decision_note,
        "created_at": _iso(report.created_at),
        "can_decide": _can_decide(actor, report),
    }


def _serialize_many(db: Session, reports: List[R], actor: User) -> List[dict]:
    users = _names(db, [r.reported_by for r in reports] + [r.decided_by for r in reports])
    teams = _team_names(db, [r.assigned_team_id for r in reports])
    return [_serialize(r, actor, users, teams) for r in reports]


# ------------------------------------------------------------ teams for the dropdown

def teams_for_reporting(db: Session, actor: User) -> List[dict]:
    if ROLE_ADMIN in _roles(actor):
        teams = db.execute(select(Team).order_by(Team.team_name)).scalars().all()
    else:
        teams = sorted(actor.teams, key=lambda t: t.team_name)
    result = []
    for team in teams:
        leads = _team_leads(team)
        result.append(
            {
                "id": team.id,
                "name": team.team_name,
                "has_team_lead": bool(leads),
                "team_leads": [lead.name for lead in leads],
            }
        )
    return result


# ------------------------------------------------------------ create

def create_report(
    db: Session, actor: User, finding_id: str, team_id: int,
    title: str, description: str, hours: int = 1,
) -> dict:
    roles = _roles(actor)
    if not roles.intersection({ROLE_ADMIN, ROLE_ANALYST}):
        raise AnomalyError("forbidden", "Only analysts and administrators can report suspicious activity.")

    title = (title or "").strip()
    description = (description or "").strip()
    if not 5 <= len(title) <= 200:
        raise AnomalyError("invalid_title", "Title must be 5 to 200 characters.")
    if not 10 <= len(description) <= 2000:
        raise AnomalyError("invalid_description", "Description must be 10 to 2000 characters.")

    team = db.get(Team, team_id)
    if team is None:
        raise AnomalyError("team_not_found", "That team does not exist.")
    if ROLE_ADMIN not in roles and team.id not in _team_ids(actor):
        raise AnomalyError("not_team_member", "You can only report to a team you belong to.")
    if not _team_leads(team):
        raise AnomalyError("no_team_lead", "That team has no active team lead to review the report.")

    # The server recomputes the finding, so scores and evidence cannot be forged.
    findings = classify_findings(db, hours=hours, limit=500)["findings"]
    finding = next((f for f in findings if f["id"] == finding_id), None)
    if finding is None:
        raise AnomalyError(
            "finding_not_found", "That finding is no longer in the selected window. Refresh and try again."
        )

    duplicate = db.execute(
        select(func.count()).select_from(R).where(
            R.finding_id == finding_id, R.assigned_team_id == team.id, R.status == "pending"
        )
    ).scalar_one()
    if duplicate:
        raise AnomalyError("duplicate_report", "A pending report for this finding already exists for that team.")

    report = R(
        finding_id=finding_id,
        title=title,
        description=description,
        category=finding["category"],
        source_ip=finding["source_ip"],
        target_ip=finding["target_ip"],
        risk_score=finding["risk_score"],
        risk_level=finding["risk_level"],
        evidence={
            "classification": finding["classification"],
            "assessment_label": finding["assessment_label"],
            "window_hours": hours,
            "details": finding["evidence"],
            "score_factors": finding["score_factors"],
        },
        reported_by=actor.id,
        assigned_team_id=team.id,
        status="pending",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    log_action(
        db, "REPORT_SUSPICIOUS_ACTIVITY", "success", actor_user_id=actor.id,
        target_type="suspicious_report", target_id=report.id,
        details=f"{finding['category']} score {finding['risk_score']} sent to team '{team.team_name}'",
    )
    return _serialize_many(db, [report], actor)[0]


# ------------------------------------------------------------ list

def list_reports(db: Session, actor: User, status: Optional[str] = None, limit: int = 100) -> dict:
    if status is not None and status not in STATUSES:
        raise AnomalyError("invalid_status", f"Status must be one of {list(STATUSES)}.")
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        raise AnomalyError("invalid_limit", "Limit must be a number.")

    visible = _visible_condition(actor)

    counts_query = select(R.status, func.count()).group_by(R.status)
    query = select(R).order_by(R.created_at.desc()).limit(limit)
    if visible is not None:
        counts_query = counts_query.where(visible)
        query = query.where(visible)
    if status:
        query = query.where(R.status == status)

    counts = {s: 0 for s in STATUSES}
    for name, number in db.execute(counts_query).all():
        counts[name] = int(number)

    reports = db.execute(query).scalars().all()
    return {
        "summary": {"total": sum(counts.values()), **counts},
        "count": len(reports),
        "items": _serialize_many(db, reports, actor),
    }


# ------------------------------------------------------------ decide

def decide_report(db: Session, actor: User, report_id: int, decision: str, note: Optional[str]) -> dict:
    if decision not in DECISIONS:
        raise AnomalyError("invalid_decision", f"Decision must be one of {list(DECISIONS)}.")

    report = db.get(R, report_id)
    if report is None:
        raise AnomalyError("report_not_found", "Report not found.")
    if report.reported_by == actor.id:
        raise AnomalyError("cannot_decide_own_report", "You cannot decide a report you submitted.")
    if report.status != "pending":
        raise AnomalyError("already_decided", "This report has already been decided.")
    if not _can_decide(actor, report):
        raise AnomalyError("forbidden", "Only a team lead of the assigned team can decide this report.")

    note = (note or "").strip()
    if len(note) > 1000:
        raise AnomalyError("invalid_note", "Note must be at most 1000 characters.")
    if decision == "dismissed" and len(note) < 5:
        raise AnomalyError("note_required", "Please give a reason (at least 5 characters) when dismissing.")

    # Atomic: the WHERE status='pending' means two simultaneous decisions cannot both win.
    result = db.execute(
        update(R)
        .where(R.id == report_id, R.status == "pending")
        .values(status=decision, decided_by=actor.id, decided_at=_now(), decision_note=note or None)
    )
    if result.rowcount != 1:
        db.rollback()
        raise AnomalyError("already_decided", "This report has already been decided.")
    db.commit()
    db.refresh(report)

    log_action(
        db,
        "REPORT_ACTION_TAKEN" if decision == "action_taken" else "REPORT_DISMISSED",
        "success", actor_user_id=actor.id,
        target_type="suspicious_report", target_id=report.id,
        details=note or None,
    )
    return _serialize_many(db, [report], actor)[0]