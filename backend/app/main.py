from datetime import datetime, timezone, timedelta
from hashlib import sha256
from sqlalchemy.exc import IntegrityError
from sqlalchemy import delete
from fastapi.responses import JSONResponse
from .incident_risk_summary import get_incident_risk_summary

from .risk_filters import (
    RiskLevel,
    SecurityPriority,
    RiskAssessmentStatus
)

from .risk_summary import get_risk_summary

from .analysis import get_analysis_summary

from .ml_alert_schemas import MLAlertDetectionRequest
from .ml_alert_api import execute_ml_alert_detection
from .alert_event_history import get_alert_event_history

from .models import IncidentStatus, AlertSeverity

from .schemas import (
    MLPredictionRequest,
    MLPredictionResponse
)

from .ml.ml_api import (
    get_ml_status,
    get_ml_metrics,
    get_ml_features,
    execute_ml_prediction
)

from .schemas import (
    IncidentCreateRequest,
    IncidentStatusUpdateRequest,
    IncidentAssignmentRequest,
    IncidentAlertLinkRequest,
    IncidentNoteRequest,
    SecurityIncidentResponse,
    IncidentAlertResponse,
    IncidentHistoryResponse
)

from .incident_management import (
    get_incident_summary,
    get_incidents,
    get_incident,
    create_incident,
    update_incident_status,
    assign_incident,
    link_incident_alert,
    add_incident_note,
    get_incident_alerts,
    get_incident_history,
    get_incident_investigators
)

from .monitoring import (
    get_monitoring_summary,
    get_monitoring_flows,
    get_monitoring_timeline,
    generate_monitoring_csv
    
)

from .alerts import (
    get_alert_summary,
    get_alert_records,
    export_alert_records
)

from fastapi.responses import StreamingResponse
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, Response, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from sqlalchemy import select, func, or_
from authlib.integrations.starlette_client import OAuth
from starlette.middleware.sessions import SessionMiddleware
from fastapi import HTTPException

from .config import settings
from .database import Base, engine, get_db
from .models import User, Role, ApprovalStatus, AuthSession
from .schemas import (
    RegisterRequest,
    LoginRequest,
    UserResponse,
    AccountApprovalResponse,
    AccountApprovalRequest,
    ManagedUserResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest
)

from .user_management import (
    get_user_summary,
    get_managed_users,
    get_managed_user,
    update_user_role,
    update_user_status
)

from .security import hash_password, verify_password, create_access_token, decode_access_token

# ==========================================
# OPERATIONAL ALERT MANAGEMENT IMPORTS
# ==========================================

from .models import (
    AlertSource,
    AlertSeverity,
    AlertStatus
)

from .schemas import (
    AlertImportRequest,
    AlertStatusUpdateRequest,
    AlertAssignmentRequest,
    AlertSeverityUpdateRequest,
    AlertNoteRequest,
    SecurityAlertResponse,
    AlertHistoryResponse
)

from .alert_management import (
    import_historical_alert,
    get_managed_alert_summary,
    get_managed_alerts,
    get_managed_alert,
    update_alert_status,
    assign_alert,
    update_alert_severity,
    add_alert_note,
    get_alert_history,
    get_available_analysts,
    require_supervisor
)
   

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    try:
        yield
    finally:
        from app.live_capture import capture
        capture.stop()

app = FastAPI(title="NetShield AI Authentication API", lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=settings.jwt_secret, same_site="lax", https_only=settings.secure_cookies)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_url],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def protect_browser_writes(request: Request, call_next):
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        origin = request.headers.get("origin")
        allowed = {settings.frontend_url.rstrip("/"), settings.backend_url.rstrip("/")}
        if (origin is not None and origin not in allowed) or request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse({"detail": "Untrusted request origin."}, status_code=403)
    return await call_next(request)

oauth = OAuth()
if settings.google_client_id and settings.google_client_secret:
    oauth.register(
        name="google",
        client_id=settings.google_client_id,
        client_secret=settings.google_client_secret,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )

def set_session_cookie(response: Response, user: User, db: Session):
    token = create_access_token(str(user.id))
    db.execute(delete(AuthSession).where(AuthSession.expires_at <= datetime.now(timezone.utc)))
    db.add(AuthSession(token_digest=sha256(token.encode()).hexdigest(), user_id=user.id, expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_minutes)))
    db.commit()
    response.set_cookie(
        key="netshield_access",
        value=token,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        max_age=settings.access_token_minutes * 60,
        path="/",
    )

def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get("netshield_access")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Session is invalid or expired.")
    session = db.get(AuthSession, sha256(token.encode()).hexdigest())
    if session is None or session.user_id != user_id or session.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session is invalid or expired.")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Account is unavailable."
        )

    if user.approval_status != ApprovalStatus.APPROVED:
        raise HTTPException(
            status_code=403,
            detail="Account approval is required."
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive."
        )

    return user

def require_administrator(
    user: User = Depends(current_user)
) -> User:

    if user.role != Role.ADMINISTRATOR:

        raise HTTPException(
            status_code=403,
            detail="Administrator access is required."
        )

    return user

def require_account_viewer(
    user: User = Depends(current_user)
) -> User:

    if user.role != Role.ADMINISTRATOR:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to view account approvals."
        )

    return user

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/auth/register", response_model=UserResponse, status_code=201)
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    if data.role == Role.ADMINISTRATOR:
        raise HTTPException(status_code=403, detail="Administrator accounts require an authorized setup process.")
    if data.role == Role.ENTERPRISE and not data.organization_name:
        raise HTTPException(status_code=400, detail="Organization name is required for Enterprise accounts.")
    email = data.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="Unable to create account with those details.")
    user = User(
        full_name=data.full_name.strip(),
        email=email,
        password_hash=hash_password(data.password),
        role=data.role,
        organization_name=data.organization_name,
        is_active=False,
        is_verified=False,
        approval_status=ApprovalStatus.PENDING,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Unable to create account with those details.")
    db.refresh(user)
    return user

@app.post("/auth/login")
def login(
    data: LoginRequest,
    response: Response,
    db: Session = Depends(get_db)
):

    user = db.scalar(
        select(User).where(
            User.email == data.email.lower()
        )
    )

    if (
        not user
        or not user.password_hash
        or not verify_password(
            data.password,
            user.password_hash
        )
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    if user.approval_status == ApprovalStatus.PENDING:

        raise HTTPException(
            status_code=403,
            detail="Your account is awaiting administrator approval."
        )

    if user.approval_status == ApprovalStatus.REJECTED:

        raise HTTPException(
            status_code=403,
            detail="Your account registration has been rejected."
        )

    if (
        user.approval_status != ApprovalStatus.APPROVED
        or not user.is_active
    ):

        raise HTTPException(
            status_code=403,
            detail="This account is unavailable. Contact your administrator."
        )

    set_session_cookie(response, user, db)

    return {
        "message": "Login successful."
    }

@app.get("/auth/me", response_model=UserResponse)
def me(user: User = Depends(current_user)):
    return user

@app.post("/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    token = request.cookies.get("netshield_access")
    if token:
        db.execute(delete(AuthSession).where(AuthSession.token_digest == sha256(token.encode()).hexdigest()))
        db.commit()
    response.delete_cookie("netshield_access", path="/", httponly=True, samesite="lax", secure=settings.secure_cookies)
    return {"message": "Logged out."}

@app.get("/auth/google")
async def google_login(request: Request):
    if not settings.google_client_id or not settings.google_client_secret:
        raise HTTPException(status_code=503, detail="Google authentication is not configured.")
    redirect_uri = f"{settings.backend_url}/auth/google/callback"
    return await oauth.google.authorize_redirect(request, redirect_uri)

@app.get("/auth/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    try:
        token = await oauth.google.authorize_access_token(request)
        info = token.get("userinfo")
        if not info:
            info = await oauth.google.parse_id_token(request, token)
        email = (info.get("email") or "").lower()
        name = info.get("name") or email.split("@")[0]
        if not email or not info.get("email_verified"):
            raise HTTPException(status_code=400, detail="Google account email could not be verified.")
        user = db.scalar(select(User).where(User.email == email))
        if not user:
            # New Google users get the least-privileged default role.
            user = User(
                full_name=name,
                email=email,
                password_hash=None,
                role=Role.SECURITY_ANALYST,
                is_active=False,
                is_verified=True,
                approval_status=ApprovalStatus.PENDING,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        if user.approval_status == ApprovalStatus.PENDING:
            raise HTTPException(
                status_code=403,
                detail="Your account is awaiting administrator approval."
            )

        if user.approval_status == ApprovalStatus.REJECTED:

            raise HTTPException(
                status_code=403,
                detail="Your account registration has been rejected."
            )

        if (
            user.approval_status != ApprovalStatus.APPROVED
            or not user.is_active
        ):

            raise HTTPException(
                status_code=403,
                detail="This account is unavailable."
            )
        response = RedirectResponse(settings.frontend_url)
        set_session_cookie(response, user, db)
        return response
    
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Google authentication could not be completed.")

@app.get("/monitoring/summary")
def monitoring_summary(
    user: User = Depends(current_user)
):
    return get_monitoring_summary()

@app.get("/monitoring/flows")
def monitoring_flows(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    protocol: str | None = None,
    label: str | None = None,
    traffic_type: str | None = None,
    user: User = Depends(current_user)
):
    return get_monitoring_flows(
        page=page,
        page_size=page_size,
        protocol=protocol,
        label=label,
        traffic_type=traffic_type
    )

@app.get("/monitoring/timeline")
def monitoring_timeline(
    interval: str = Query(default="hour", pattern="^(hour|day)$"),
    user: User = Depends(current_user)
):
    return get_monitoring_timeline(interval=interval)

@app.get("/monitoring/export")
def monitoring_export(
    protocol: str | None = None,
    label: str | None = None,
    traffic_type: str | None = None,
    user: User = Depends(current_user)
):
    csv_content = generate_monitoring_csv(
        protocol=protocol,
        label=label,
        traffic_type=traffic_type
    )

    return StreamingResponse(
        iter([csv_content]),
        media_type="text/csv",
        headers={
            "Content-Disposition": (
                'attachment; filename="netshield_traffic_report.csv"'
            )
        }
    )
@app.get("/alerts/summary", tags=["Alert Management"])
def alert_summary(
    user: User = Depends(current_user)
):
    return get_alert_summary()


@app.get("/alerts/records", tags=["Alert Management"])
def alert_records(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    protocol: str | None = None,
    label: str | None = None,
    user: User = Depends(current_user)
):
    return get_alert_records(
        page=page,
        page_size=page_size,
        protocol=protocol,
        label=label
    )


@app.get("/alerts/export", tags=["Alert Management"])
def alert_export(
    protocol: str | None = None,
    label: str | None = None,
    user: User = Depends(current_user)
):
    csv_content = export_alert_records(
        protocol=protocol,
        label=label
    )

    return StreamingResponse(
        iter([csv_content]),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                'attachment; filename="netshield_alert_report.csv"'
        }
    )

@app.get("/analysis/summary", tags=["AI Network Analysis"])
def analysis_summary(
    user: User = Depends(current_user)
):
    return get_analysis_summary()

# ==========================================
# ACCOUNT APPROVAL MANAGEMENT
# ==========================================

@app.get(
    "/admin/accounts/summary",
    tags=["Account Approvals"]
)
def account_summary(
    viewer: User = Depends(require_account_viewer),
    db: Session = Depends(get_db)
):

    total = db.scalar(
        select(func.count(User.id))
    ) or 0

    pending = db.scalar(
        select(func.count(User.id)).where(
            User.approval_status == ApprovalStatus.PENDING
        )
    ) or 0

    approved = db.scalar(
        select(func.count(User.id)).where(
            User.approval_status == ApprovalStatus.APPROVED
        )
    ) or 0

    rejected = db.scalar(
        select(func.count(User.id)).where(
            User.approval_status == ApprovalStatus.REJECTED
        )
    ) or 0

    return {
        "total_accounts": total,
        "pending_accounts": pending,
        "approved_accounts": approved,
        "rejected_accounts": rejected
    }

@app.get(
    "/admin/accounts",
    tags=["Account Approvals"]
)
def get_accounts(
    status: ApprovalStatus | None = None,
    role: Role | None = None,
    search: str | None = Query(
        default=None,
        max_length=255
    ),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    viewer: User = Depends(require_account_viewer),
    db: Session = Depends(get_db)
):

    filters = []

    if status is not None:
        filters.append(
            User.approval_status == status
        )

    if role is not None:
        filters.append(
            User.role == role
        )

    if search and search.strip():

        search_value = f"%{search.strip()}%"

        filters.append(
            or_(
                User.full_name.ilike(search_value),
                User.email.ilike(search_value)
            )
        )

    total = db.scalar(
        select(func.count(User.id)).where(*filters)
    ) or 0

    statement = (
        select(User)
        .where(*filters)
        .order_by(User.created_at.desc(), User.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )

    users = db.scalars(statement).all()

    return {
        "page": page,
        "page_size": page_size,
        "total_records": total,
        "total_pages": (
            total + page_size - 1
        ) // page_size,
        "records": [
            AccountApprovalResponse.model_validate(user)
            for user in users
        ]
    }

@app.patch(
    "/admin/accounts/{user_id}/approval",
    response_model=AccountApprovalResponse,
    tags=["Account Approvals"]
)
def review_account(
    user_id: int,
    data: AccountApprovalRequest,
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    if user_id == administrator.id:

        raise HTTPException(
            status_code=400,
            detail="You cannot review your own account."
        )

    target_user = db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
    )

    if not target_user:

        raise HTTPException(
            status_code=404,
            detail="Account not found."
        )

    if target_user.role == Role.ADMINISTRATOR:

        raise HTTPException(
            status_code=403,
            detail="Administrator accounts require an authorized setup process."
        )

    if target_user.approval_status != ApprovalStatus.PENDING:

        raise HTTPException(
            status_code=409,
            detail="Only pending accounts can be reviewed."
        )

    if data.action == "APPROVE":

        target_user.approval_status = ApprovalStatus.APPROVED
        target_user.is_active = True
        target_user.rejection_reason = None

    elif data.action == "REJECT":

        reason = (data.rejection_reason or "").strip()

        if not reason:

            raise HTTPException(
                status_code=400,
                detail="Rejection reason is required."
            )

        target_user.approval_status = ApprovalStatus.REJECTED
        target_user.is_active = False
        target_user.rejection_reason = reason

    target_user.reviewed_by = administrator.id
    target_user.reviewed_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(target_user)

    return target_user


# ==========================================
# USER MANAGEMENT API ENDPOINTS
# ==========================================


@app.get(
    "/admin/users/summary",
    tags=["User Management"]
)
def user_management_summary(
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_user_summary(db)


@app.get(
    "/admin/users",
    tags=["User Management"]
)
def user_management_list(
    search: str | None = Query(
        default=None,
        max_length=255
    ),
    role: Role | None = None,
    is_active: bool | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_managed_users(
        db=db,
        search=search,
        role=role,
        is_active=is_active,
        page=page,
        page_size=page_size
    )


@app.get(
    "/admin/users/{user_id}",
    response_model=ManagedUserResponse,
    tags=["User Management"]
)
def user_management_details(
    user_id: int,
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_managed_user(
        db=db,
        user_id=user_id
    )


@app.patch(
    "/admin/users/{user_id}/role",
    response_model=ManagedUserResponse,
    tags=["User Management"]
)
def user_management_role(
    user_id: int,
    data: UserRoleUpdateRequest,
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return update_user_role(
        db=db,
        user_id=user_id,
        new_role=data.role,
        administrator_id=administrator.id
    )


@app.patch(
    "/admin/users/{user_id}/status",
    response_model=ManagedUserResponse,
    tags=["User Management"]
)
def user_management_status(
    user_id: int,
    data: UserStatusUpdateRequest,
    administrator: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return update_user_status(
        db=db,
        user_id=user_id,
        is_active=data.is_active,
        administrator_id=administrator.id
    )

# ==========================================
# OPERATIONAL ALERT MANAGEMENT
# ==========================================

@app.get(
    "/alerts/managed/summary",
    tags=["Operational Alert Management"]
)
def managed_alert_summary_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_managed_alert_summary(db)

@app.get(
    "/alerts/managed/risk-summary",
    tags=["Operational Alert Management"]
)
def managed_alert_risk_summary_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_risk_summary(db)


@app.get(
    "/alerts/managed",
    tags=["Operational Alert Management"]
)
def managed_alert_list_api(
    status: AlertStatus | None = None,
    severity: AlertSeverity | None = None,
    source: AlertSource | None = None,

    # MODULE 5 - SECURITY RISK FILTERS

    risk_level: RiskLevel | None = None,

    priority: SecurityPriority | None = None,

    min_risk_score: int | None = Query(
        default=None,
        ge=0,
        le=100
    ),

    max_risk_score: int | None = Query(
        default=None,
        ge=0,
        le=100
    ),

    assessment_status: RiskAssessmentStatus | None = None,

    # EXISTING PAGINATION

    page: int = Query(
        default=1,
        ge=1
    ),

    page_size: int = Query(
        default=10,
        ge=1,
        le=100
    ),

    # EXISTING AUTHENTICATION AND DATABASE

    user: User = Depends(require_administrator),

    db: Session = Depends(get_db)
):

    return get_managed_alerts(
        db=db,
        status=status,
        severity=severity,
        source=source,
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        priority=priority,
        min_risk_score=min_risk_score,
        max_risk_score=max_risk_score,
        assessment_status=assessment_status
    )

@app.get(
    "/alerts/managed/analysts",
    tags=["Operational Alert Management"]
)
def available_analysts_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    require_supervisor(user)
    return get_available_analysts(db)


@app.post(
    "/alerts/import",
    response_model=SecurityAlertResponse,
    tags=["Operational Alert Management"]
)
def import_alert_api(
    data: AlertImportRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return import_historical_alert(
        db=db,
        flow_id=data.flow_id,
        user=user
    )


@app.get(
    "/alerts/managed/{alert_id}",
    response_model=SecurityAlertResponse,
    tags=["Operational Alert Management"]
)
def managed_alert_details_api(
    alert_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_managed_alert(db, alert_id)


@app.patch(
    "/alerts/managed/{alert_id}/status",
    response_model=SecurityAlertResponse,
    tags=["Operational Alert Management"]
)
def alert_status_api(
    alert_id: int,
    data: AlertStatusUpdateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return update_alert_status(
        db=db,
        alert_id=alert_id,
        new_status=data.status,
        notes=data.notes,
        user=user
    )


@app.patch(
    "/alerts/managed/{alert_id}/assignment",
    response_model=SecurityAlertResponse,
    tags=["Operational Alert Management"]
)
def alert_assignment_api(
    alert_id: int,
    data: AlertAssignmentRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return assign_alert(
        db=db,
        alert_id=alert_id,
        assigned_to=data.assigned_to,
        user=user
    )


@app.patch(
    "/alerts/managed/{alert_id}/severity",
    response_model=SecurityAlertResponse,
    tags=["Operational Alert Management"]
)
def alert_severity_api(
    alert_id: int,
    data: AlertSeverityUpdateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return update_alert_severity(
        db=db,
        alert_id=alert_id,
        severity=data.severity,
        reason=data.reason,
        user=user
    )


@app.post(
    "/alerts/managed/{alert_id}/notes",
    tags=["Operational Alert Management"]
)
def alert_note_api(
    alert_id: int,
    data: AlertNoteRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return add_alert_note(
        db=db,
        alert_id=alert_id,
        notes=data.notes,
        user=user
    )


@app.get(
    "/alerts/managed/{alert_id}/history",
    response_model=list[AlertHistoryResponse],
    tags=["Operational Alert Management"]
)
def alert_history_api(
    alert_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_alert_history(db, alert_id)


# ==========================================
# INCIDENT MANAGEMENT API ENDPOINTS
# ==========================================

@app.get(
    "/incidents/summary",
    tags=["Incident Management"]
)
def incident_summary_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_incident_summary(db, user)


@app.get(
    "/incidents/investigators",
    tags=["Incident Management"]
)
def incident_investigators_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_incident_investigators(db, user)


@app.get(
    "/incidents",
    tags=["Incident Management"]
)
def incident_list_api(
    status: IncidentStatus | None = None,
    severity: AlertSeverity | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
        risk_level: RiskLevel | None = None,

    priority: SecurityPriority | None = None,

    min_risk_score: int | None = Query(
        None, ge=0, le=100
    ),

    max_risk_score: int | None = Query(
        None, ge=0, le=100
    ),

    assessment_status: RiskAssessmentStatus | None = None,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
        return get_incidents(
        db=db,
        user=user,
        status=status,
        severity=severity,
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        priority=priority,
        min_risk_score=min_risk_score,
        max_risk_score=max_risk_score,
        assessment_status=assessment_status
    )
     

@app.post(
    "/incidents",
    response_model=SecurityIncidentResponse,
    status_code=201,
    tags=["Incident Management"]
)
def incident_create_api(
    data: IncidentCreateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return create_incident(db, data, user)

# ==========================================
# INCIDENT RISK SUMMARY
# ==========================================

@app.get(
    "/incidents/risk-summary",
    tags=["Incident Management"]
)
def incident_risk_summary_api(
    user=Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_incident_risk_summary(
        db=db,
        user=user
    )

@app.get(
    "/incidents/{incident_id}",
    response_model=SecurityIncidentResponse,
    tags=["Incident Management"]
)
def incident_details_api(
    incident_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_incident(db, incident_id, user)


@app.patch(
    "/incidents/{incident_id}/status",
    response_model=SecurityIncidentResponse,
    tags=["Incident Management"]
)
def incident_status_api(
    incident_id: int,
    data: IncidentStatusUpdateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return update_incident_status(
        db=db,
        incident_id=incident_id,
        new_status=data.status,
        notes=data.notes,
        user=user
    )


@app.patch(
    "/incidents/{incident_id}/assignment",
    response_model=SecurityIncidentResponse,
    tags=["Incident Management"]
)
def incident_assignment_api(
    incident_id: int,
    data: IncidentAssignmentRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return assign_incident(
        db=db,
        incident_id=incident_id,
        assigned_to=data.assigned_to,
        user=user
    )


@app.post(
    "/incidents/{incident_id}/alerts",
    response_model=IncidentAlertResponse,
    status_code=201,
    tags=["Incident Management"]
)
def incident_link_alert_api(
    incident_id: int,
    data: IncidentAlertLinkRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return link_incident_alert(
        db=db,
        incident_id=incident_id,
        alert_id=data.alert_id,
        user=user
    )


@app.get(
    "/incidents/{incident_id}/alerts",
    response_model=list[IncidentAlertResponse],
    tags=["Incident Management"]
)
def incident_alerts_api(
    incident_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_incident_alerts(
        db, incident_id, user
    )


@app.post(
    "/incidents/{incident_id}/notes",
    tags=["Incident Management"]
)
def incident_note_api(
    incident_id: int,
    data: IncidentNoteRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return add_incident_note(
        db=db,
        incident_id=incident_id,
        notes=data.notes,
        user=user
    )


@app.get(
    "/incidents/{incident_id}/history",
    response_model=list[IncidentHistoryResponse],
    tags=["Incident Management"]
)
def incident_history_api(
    incident_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):
    return get_incident_history(
        db, incident_id, user
    )


# ==========================================
# MACHINE LEARNING API ENDPOINTS
# ==========================================


@app.get(
    "/ml/status",
    tags=["AI Detection Engine"]
)
def ml_status_api(
    user: User = Depends(current_user)
):

    return get_ml_status()


@app.get(
    "/ml/metrics",
    tags=["AI Detection Engine"]
)
def ml_metrics_api(
    user: User = Depends(current_user)
):

    try:

        return get_ml_metrics()

    except FileNotFoundError:

        raise HTTPException(
            status_code=503,
            detail="Model evaluation metrics are unavailable."
        )


@app.get(
    "/ml/features",
    tags=["AI Detection Engine"]
)
def ml_features_api(
    user: User = Depends(current_user)
):

    return get_ml_features()


@app.post(
    "/ml/predict",
    response_model=MLPredictionResponse,
    tags=["AI Detection Engine"]
)
def ml_prediction_api(
    data: MLPredictionRequest,
    user: User = Depends(current_user)
):

    if not get_ml_status()["engine_ready"]:

        raise HTTPException(
            status_code=503,
            detail="AI detection engine is unavailable."
        )

    try:

        return execute_ml_prediction(
            features=data.features
        )

    except ValueError as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

# ==========================================
# AUTOMATED AI DETECTION AND INTRUSION FORECAST
# ==========================================

from fastapi import Query

from .ml.historical_detection import (
    run_historical_detection
)

from .ml.intrusion_forecast import (
    generate_intrusion_forecast
)

from .ml.detection_reports import (
    generate_detection_report
)


@app.get(
    "/ml/historical-detection",
    tags=["AI Historical Detection"]
)
def historical_detection_api(

    limit: int = Query(
        default=100,
        ge=1,
        le=500
    ),

    offset: int = Query(
        default=0,
        ge=0,
        le=1048574
    ),

    user: User = Depends(current_user)

):

    return run_historical_detection(
        limit=limit,
        offset=offset
    )


@app.get(
    "/ml/intrusion-forecast",
    tags=["AI Historical Detection"]
)
def intrusion_forecast_api(

    limit: int = Query(
        default=500,
        ge=20,
        le=2000
    ),

    offset: int = Query(
        default=0,
        ge=0,
        le=1048574
    ),

    user: User = Depends(current_user)

):

    detection = run_historical_detection(
        limit=limit,
        offset=offset
    )

    return generate_intrusion_forecast(
        detection["records"]
    )


@app.get(
    "/ml/detection-report",
    tags=["AI Historical Detection"]
)
def detection_report_api(

    limit: int = Query(
        default=100,
        ge=1,
        le=500
    ),

    offset: int = Query(
        default=0,
        ge=0,
        le=1048574
    ),

    user: User = Depends(current_user)

):

    detection = run_historical_detection(
        limit=limit,
        offset=offset
    )

    return generate_detection_report(
        detection["records"]
    )

# ==========================================
# TEAM MANAGEMENT API ENDPOINTS
# ==========================================

from .schemas import (
    TeamCreateRequest,
    TeamUpdateRequest,
    TeamMemberRequest,
    TeamLeaderRequest,
    TeamStatusRequest
)

from .team_management import (
    get_teams,
    get_team,
    get_team_summary,
    get_team_members,
    create_team,
    update_team,
    add_team_member,
    remove_team_member,
    assign_team_leader,
    update_team_status,
    get_available_team_users,
    get_organizations,
    serialize_team
)


@app.get(
    "/teams/summary",
    tags=["Team Management"]
)
def team_summary_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_team_summary(db, user)


@app.get(
    "/teams/organizations",
    tags=["Team Management"]
)
def team_organizations_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_organizations(db, user)


@app.get(
    "/teams",
    tags=["Team Management"]
)
def team_list_api(
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_teams(db, user)


@app.post(
    "/teams",
    status_code=201,
    tags=["Team Management"]
)
def team_create_api(
    data: TeamCreateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return create_team(db, data, user)


@app.get(
    "/teams/{team_id}",
    tags=["Team Management"]
)
def team_details_api(
    team_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    team = get_team(db, team_id, user)

    return {
        **serialize_team(db, team),
        "members": get_team_members(
            db, team_id, user
        )
    }


@app.patch(
    "/teams/{team_id}",
    tags=["Team Management"]
)
def team_update_api(
    team_id: int,
    data: TeamUpdateRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return update_team(db, team_id, data, user)


@app.get(
    "/teams/{team_id}/members",
    tags=["Team Management"]
)
def team_members_api(
    team_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_team_members(db, team_id, user)


@app.get(
    "/teams/{team_id}/available-users",
    tags=["Team Management"]
)
def team_available_users_api(
    team_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return get_available_team_users(
        db, team_id, user
    )


@app.post(
    "/teams/{team_id}/members",
    status_code=201,
    tags=["Team Management"]
)
def team_add_member_api(
    team_id: int,
    data: TeamMemberRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return add_team_member(
        db,
        team_id,
        data.user_id,
        user
    )


@app.delete(
    "/teams/{team_id}/members/{user_id}",
    tags=["Team Management"]
)
def team_remove_member_api(
    team_id: int,
    user_id: int,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return remove_team_member(
        db,
        team_id,
        user_id,
        user
    )


@app.patch(
    "/teams/{team_id}/leader",
    tags=["Team Management"]
)
def team_leader_api(
    team_id: int,
    data: TeamLeaderRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return assign_team_leader(
        db,
        team_id,
        data.user_id,
        user
    )


@app.patch(
    "/teams/{team_id}/status",
    tags=["Team Management"]
)
def team_status_api(
    team_id: int,
    data: TeamStatusRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    return update_team_status(
        db,
        team_id,
        data.is_active,
        user
    )

@app.post(
    "/ml/detect-and-alert",
    tags=["ML Threat Detection"]
)
def ml_detect_and_alert_api(
    request: MLAlertDetectionRequest,
    user: User = Depends(require_administrator),
    db: Session = Depends(get_db)
):

    role = getattr(user.role, "value", user.role)

    if role not in {
        "SECURITY_ANALYST",
        "SOC_TEAM",
        "ADMINISTRATOR"
    }:

        raise HTTPException(
            status_code=403,
            detail="You are not authorized to generate security alerts."
        )

    return execute_ml_alert_detection(
        db=db,
        request=request
    )

@app.get(
    "/alerts/managed/{alert_id}/events",
    tags=["Operational Alert Management"]
)
def managed_alert_event_history_api(
    alert_id: int,

    page: int = Query(1, ge=1),

    page_size: int = Query(20, ge=1, le=100),

    user: User = Depends(require_administrator),

    db: Session = Depends(get_db)
):

    role = getattr(user.role, "value", user.role)

    if role not in {
        "SECURITY_ANALYST",
        "SOC_TEAM",
        "ADMINISTRATOR"
    }:

        raise HTTPException(
            status_code=403,
            detail="You are not authorized to view threat events."
        )

    return get_alert_event_history(
        db=db,
        alert_id=alert_id,
        page=page,
        page_size=page_size
    )

from .notification_api import build_notification_router
app.include_router(build_notification_router(current_user))

from .response_tasks import build_task_router
app.include_router(build_task_router(require_administrator))

from .security_analytics import build_analytics_router
app.include_router(build_analytics_router(current_user))

from .organization_registry import build_organization_router
app.include_router(build_organization_router(require_administrator))

from .module7_api import build_module7_router
app.include_router(build_module7_router(current_user))

from app.live_capture import build_live_router
app.include_router(build_live_router(require_administrator))
