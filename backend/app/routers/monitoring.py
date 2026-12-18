import threading
import time
from datetime import datetime
from typing import NoReturn, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import log_action
from app.database import get_db
from app.dependencies import require_roles
from app.models import User
from app.monitoring import analytics, indicators, system_health
from app.monitoring import flows as flow_service
from app.monitoring.session_manager import monitoring_manager
from app.monitoring.tshark import CaptureError, list_interfaces

router = APIRouter(prefix="/monitoring", tags=["Monitoring"])

# Everyone with a monitoring role may VIEW. Only administrators and analysts may START or STOP.
view_access = require_roles("administrator", "security_analyst", "team_lead")
capture_access = require_roles("administrator", "security_analyst")

COOLDOWN_SECONDS = 2.0
_cooldown_lock = threading.Lock()
_last_call = {"start": 0.0, "stop": 0.0}


class StartCaptureRequest(BaseModel):
    interface_id: str = Field(min_length=1, max_length=255)


CAPTURE_STATUS = {
    "already_running": 409,
    "not_running": 409,
    "too_fast": 429,
    "invalid_interface": 400,
    "interface_down": 400,
    "permission_denied": 403,
    "tshark_missing": 503,
    "tshark_failed": 503,
    "driver_missing": 503,
}

ANALYTICS_STATUS = {"session_not_found": 404}   # every other analytics error is a 400


def raise_capture_error(error: CaptureError) -> NoReturn:
    """Capture errors are sent as {code, message}, so the page can show a hint for each code."""
    raise HTTPException(
        status_code=CAPTURE_STATUS.get(error.code, 500),
        detail={"code": error.code, "message": error.message},
    )


def raise_analytics_error(error: analytics.AnalyticsError) -> NoReturn:
    raise HTTPException(
        status_code=ANALYTICS_STATUS.get(error.code, 400),
        detail={"code": error.code, "message": error.message},
    )


def enforce_cooldown(action: str) -> None:
    """Stops rapid repeated clicks from starting or stopping a capture over and over."""
    with _cooldown_lock:
        now = time.monotonic()
        if now - _last_call[action] < COOLDOWN_SECONDS:
            raise HTTPException(
                status_code=429,
                detail={"code": "too_fast", "message": "Please wait a moment before trying again."},
            )
        _last_call[action] = now


def record(db: Session, action: str, outcome: str, user_id: int, target_id: Optional[int], details: str) -> None:
    """An audit-log problem must never break monitoring itself."""
    try:
        log_action(
            db, action, outcome, actor_user_id=user_id,
            target_type="monitoring_session", target_id=target_id, details=details[:300],
        )
    except Exception:
        db.rollback()


# ---------------- capture control ----------------

@router.get("/interfaces")
def get_interfaces(
    refresh: bool = Query(default=False),
    user: User = Depends(view_access),
):
    try:
        return {"interfaces": list_interfaces(force=refresh)}
    except CaptureError as error:
        raise_capture_error(error)


@router.post("/start")
def start_monitoring(
    data: StartCaptureRequest,
    user: User = Depends(capture_access),
    db: Session = Depends(get_db),
):
    enforce_cooldown("start")
    try:
        result = monitoring_manager.start(interface_id=data.interface_id, user_id=user.id)
    except CaptureError as error:
        record(db, "START_MONITORING", "failure", user.id, None, f"{error.code}: {error.message}")
        raise_capture_error(error)
    record(db, "START_MONITORING", "success", user.id, result.get("session_id"),
           f"Interface: {result.get('interface')}")
    return result


@router.post("/stop")
def stop_monitoring(
    user: User = Depends(capture_access),
    db: Session = Depends(get_db),
):
    enforce_cooldown("stop")
    try:
        result = monitoring_manager.stop()
    except CaptureError as error:
        raise_capture_error(error)
    lost = result["queue_dropped"] + result["db_dropped"]
    record(db, "STOP_MONITORING", "success", user.id, result.get("session_id"),
           f"{result['packets_stored']} packets saved, {lost} lost")
    return result


@router.get("/status")
def monitoring_status(user: User = Depends(view_access)):
    return monitoring_manager.status()


@router.get("/health")
def get_system_health(
    interface_name: Optional[str] = None,
    user: User = Depends(view_access),
):
    return system_health.read(interface_name)


# ---------------- sessions and analytics ----------------

@router.get("/sessions")
def get_sessions(
    limit: int = Query(default=20, ge=1, le=100),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    return {"sessions": analytics.list_sessions(db, limit)}


@router.get("/sessions/{session_id}/summary")
def get_summary(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    top: int = Query(default=10, ge=1, le=50),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return analytics.summary(db, session_id, minutes, top)
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)


@router.get("/sessions/{session_id}/protocols")
def get_protocols(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return analytics.protocol_stats(db, session_id, minutes)
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)


@router.get("/sessions/{session_id}/timeline")
def get_timeline(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    bucket_seconds: Optional[int] = Query(default=None),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return analytics.timeline(db, session_id, minutes, bucket_seconds)
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)


@router.get("/sessions/{session_id}/flows")
def get_flows(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    limit: int = Query(default=10, ge=1, le=50),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return flow_service.flow_summary(db, session_id, minutes, limit)
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)


@router.get("/sessions/{session_id}/indicators")
def get_indicators(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return indicators.indicators(db, session_id, minutes)
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)


@router.get("/sessions/{session_id}/packets")
def get_packets(
    session_id: int,
    minutes: Optional[int] = Query(default=None),
    ip: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    port: Optional[int] = Query(default=None, ge=0, le=65535),
    direction: Optional[str] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):
    try:
        return analytics.search_packets(
            db=db, session_id=session_id, minutes=minutes, ip=ip, src_ip=src_ip, dst_ip=dst_ip,
            protocol=protocol, port=port, direction=direction, date_from=date_from,
            date_to=date_to, limit=limit, offset=offset,
        )
    except analytics.AnalyticsError as error:
        raise_analytics_error(error)