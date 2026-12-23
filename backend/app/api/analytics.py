from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.services.analytics_dashboard import WINDOW_OPTIONS, build_analytics_dashboard
from app.services.analytics_export import build_threat_report_xlsx

router = APIRouter(prefix="/analytics-dashboard", tags=["Analytics Dashboard"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")


def _snapshot(db: Session, window_minutes: int) -> dict:
    try:
        return build_analytics_dashboard(db, window_minutes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("")
def get_analytics_dashboard(
    window_minutes: int = Query(default=60),
    db: Session = Depends(get_db),
    actor=Depends(require_roles(*VIEW_ROLES)),
):
    if window_minutes not in WINDOW_OPTIONS:
        raise HTTPException(status_code=422, detail=f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.")
    return _snapshot(db, window_minutes)


@router.get("/threat-report.xlsx")
def download_threat_report(
    window_minutes: int = Query(default=60),
    db: Session = Depends(get_db),
    actor=Depends(require_roles(*VIEW_ROLES)),
):
    if window_minutes not in WINDOW_OPTIONS:
        raise HTTPException(status_code=422, detail=f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.")
    snapshot = _snapshot(db, window_minutes)
    payload = build_threat_report_xlsx(snapshot)
    return Response(
        content=payload,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=netshield-threat-intelligence-report.xlsx"},
    )
