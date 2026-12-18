from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.anomaly import reports as report_service
from app.anomaly.behavior import behavior_analysis
from app.anomaly.classification import classify_findings
from app.anomaly.denials import access_attempts
from app.anomaly.errors import AnomalyError
from app.anomaly.new_ips import list_new_ips
from app.anomaly.patterns import pattern_analysis
from app.database import get_db
from app.dependencies import require_roles
from app.models import User

router = APIRouter(prefix="/anomaly", tags=["Anomaly Detection"])

# Everyone with a monitoring role can VIEW. Analysts and administrators REPORT.
# Team leads and administrators DECIDE.
view_access = require_roles("administrator", "security_analyst", "team_lead")
report_access = require_roles("administrator", "security_analyst")
decide_access = require_roles("administrator", "team_lead")

ERROR_STATUS = {
    "forbidden": 403,
    "not_team_member": 403,
    "cannot_decide_own_report": 403,
    "finding_not_found": 404,
    "report_not_found": 404,
    "team_not_found": 404,
    "already_decided": 409,
    "duplicate_report": 409,
}


def run(function, *args, **kwargs):
    """Call a service function and turn its AnomalyError into {code, message}."""
    try:
        return function(*args, **kwargs)
    except AnomalyError as error:
        raise HTTPException(
            status_code=ERROR_STATUS.get(error.code, 400),
            detail={"code": error.code, "message": error.message},
        )


class ReportCreate(BaseModel):
    finding_id: str = Field(min_length=1, max_length=255)
    team_id: int
    title: str = Field(max_length=200)
    description: str = Field(max_length=2000)
    hours: int = 1


class DecisionBody(BaseModel):
    decision: str = Field(max_length=20)
    note: Optional[str] = Field(default=None, max_length=1000)


# ---------------- cards at the top of the page ----------------

@router.get("/overview")
def overview(hours: int = Query(default=1), user: User = Depends(view_access), db: Session = Depends(get_db)):
    behavior = run(behavior_analysis, db, hours=hours, limit=1)
    classified = run(classify_findings, db, hours=hours, limit=1)
    reports = run(report_service.list_reports, db, user, limit=1)
    return {
        "window_hours": hours,
        "packets_analyzed": behavior["summary"]["packets_analyzed"],
        "unique_source_ips": behavior["summary"]["unique_source_ips"],
        "traffic_bytes": behavior["summary"]["traffic_bytes"],
        "new_ips": classified["summary"]["by_category"].get("new_ip", 0),
        "classified_findings": classified["summary"]["total"],
        "pending_reports": reports["summary"]["pending"],
    }


# ---------------- 01 network behavior analysis ----------------

@router.get("/behavior")
def behavior(
    hours: int = Query(default=1),
    limit: int = Query(default=100),
    sort: str = Query(default="bytes"),
    ip: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    return run(behavior_analysis, db, hours=hours, limit=limit, sort=sort, ip=ip, protocol=protocol)


# ---------------- 02 suspicious activity ----------------

@router.get("/suspicious")
def suspicious(hours: int = Query(default=1), user: User = Depends(view_access), db: Session = Depends(get_db)):
    classified = run(classify_findings, db, hours=hours, limit=500)
    findings = classified["findings"]
    alerts = [f for f in findings if f["category"] in ("port_sweep", "host_fanout")][:10]
    by_category = classified["summary"]["by_category"]
    return {
        "window_hours": hours,
        "composition": {
            "new_ips": by_category.get("new_ip", 0),
            "port_sweeps": by_category.get("port_sweep", 0),
            "host_fanouts": by_category.get("host_fanout", 0),
            "access_denials": by_category.get("access_denied", 0),
        },
        "alerts": alerts,
        "new_ips": run(list_new_ips, db, hours),
        "access_attempts": run(access_attempts, db, hours),
        "note": (
            "A newly observed IP address is a first sighting, not proof of an attack. Access "
            "events reflect role-based authorization denials; explicit per-data security-clearance "
            "levels are not defined in the user model."
        ),
    }


@router.get("/teams")
def teams(user: User = Depends(report_access), db: Session = Depends(get_db)):
    return {"teams": report_service.teams_for_reporting(db, user)}


@router.post("/reports", status_code=201)
def create_report(data: ReportCreate, user: User = Depends(report_access), db: Session = Depends(get_db)):
    return run(
        report_service.create_report, db, user, data.finding_id, data.team_id,
        data.title, data.description, data.hours,
    )


@router.get("/reports")
def reports(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    return run(report_service.list_reports, db, user, status or None, limit)


@router.post("/reports/{report_id}/decision")
def decide(report_id: int, data: DecisionBody, user: User = Depends(decide_access), db: Session = Depends(get_db)):
    return run(report_service.decide_report, db, user, report_id, data.decision, data.note)


# ---------------- 03 pattern recognition ----------------

@router.get("/patterns")
def patterns(
    days: int = Query(default=30),
    limit: int = Query(default=50),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    return run(pattern_analysis, db, days=days, limit=limit)


# ---------------- 04 anomaly classification ----------------

@router.get("/classification")
def classification(
    hours: int = Query(default=1),
    limit: int = Query(default=100),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    return run(classify_findings, db, hours=hours, limit=limit)