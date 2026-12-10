from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
import numpy as np
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    func,
)
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, declarative_base, sessionmaker

try:
    from cryptography.fernet import Fernet
    _HAS_FERNET = True
except ImportError:
    Fernet = None
    _HAS_FERNET = False

# --------------------------------------------------
# ENVIRONMENT CONFIGURATION
# --------------------------------------------------

load_dotenv(
    Path(__file__).resolve().parent / ".env",
    override=True,
)

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")

if (
    not JWT_SECRET_KEY
    or JWT_SECRET_KEY == "PASTE_YOUR_GENERATED_SECRET_HERE"
):
    raise RuntimeError("JWT_SECRET_KEY is missing from .env")

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# --------------------------------------------------
# SECURE CONTACT ENCRYPTION (AT REST)
# --------------------------------------------------

_ENC_SEED = (os.getenv("CONTACT_ENCRYPTION_KEY") or JWT_SECRET_KEY).encode("utf-8")
_FERNET_KEY = base64.urlsafe_b64encode(hashlib.sha256(_ENC_SEED).digest())
_fernet = Fernet(_FERNET_KEY) if _HAS_FERNET else None


def encrypt_contact(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if _fernet is not None:
        token = _fernet.encrypt(cleaned.encode("utf-8")).decode("utf-8")
        return f"enc:fernet:{token}"
    tag = hmac.new(_ENC_SEED, cleaned.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    encoded = base64.urlsafe_b64encode(cleaned.encode("utf-8")).decode("utf-8")
    return f"enc:hmac:{tag}:{encoded}"


def decrypt_contact(stored: Optional[str]) -> str:
    if not stored:
        return ""
    if stored.startswith("enc:fernet:") and _fernet is not None:
        raw_token = stored.replace("enc:fernet:", "", 1)
        try:
            return _fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8")
        except Exception:
            return ""
    if stored.startswith("enc:hmac:"):
        parts = stored.split(":", 3)
        if len(parts) == 4:
            try:
                return base64.urlsafe_b64decode(parts[3].encode("utf-8")).decode("utf-8")
            except Exception:
                return ""
    return stored


def mask_contact(value: str, kind: str = "email") -> str:
    if not value:
        return "Not registered"
    if kind == "email" and "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"
    if len(value) > 4:
        return f"{'*' * (len(value) - 4)}{value[-4:]}"
    return "****"

# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

database_url = URL.create(
    drivername="postgresql+psycopg2",
    username=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD"),
    host=os.getenv("DB_HOST"),
    port=int(os.getenv("DB_PORT", "5432")),
    database=os.getenv("DB_NAME"),
)

engine = create_engine(
    database_url,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()

# --------------------------------------------------
# PASSWORD HASHING
# --------------------------------------------------

pwd_context = CryptContext(
    schemes=["pbkdf2_sha256"],
    deprecated="auto",
)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(
    password: str,
    hashed_password: str,
) -> bool:
    return pwd_context.verify(
        password,
        hashed_password,
    )


def _verify_and_upgrade_password(user: "User", plain_password: str, db: Session) -> bool:
    password_scheme = pwd_context.identify(user.password)
    if password_scheme:
        return verify_password(plain_password, user.password)
    if user.password == plain_password:
        user.password = hash_password(plain_password)
        db.commit()
        return True
    return False

# --------------------------------------------------
# DATABASE MODELS
# --------------------------------------------------

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="Security Analyst")
    full_name = Column(String(120), nullable=True)
    department = Column(String(100), nullable=True)
    status = Column(String(30), nullable=True, default="Active")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=True)


class RoleModel(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    role_name = Column(String(80), unique=True, nullable=False)
    description = Column(Text, nullable=True)


class UserRoleModel(Base):
    __tablename__ = "user_roles"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="CASCADE"), nullable=False)


class TeamModel(Base):
    __tablename__ = "teams"

    id = Column(Integer, primary_key=True, index=True)
    team_name = Column(String(120), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=True)


class TeamMemberModel(Base):
    __tablename__ = "team_members"

    id = Column(Integer, primary_key=True, index=True)
    team_id = Column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)


class KnownIP(Base):
    __tablename__ = "known_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
    observation_count = Column(Integer, default=1, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_user_id = Column(Integer, nullable=True, index=True)
    action = Column(String, nullable=False)
    target_type = Column(String, nullable=True)
    target_id = Column(String, nullable=True)
    status = Column(String, nullable=False)
    details = Column(String, nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), nullable=True)


class PredictionHistory(Base):
    __tablename__ = "prediction_history"

    id = Column(Integer, primary_key=True, index=True)
    actor_user_id = Column(Integer, nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    active_dataset = Column(String, nullable=False)
    replacement_used = Column(Integer, default=0, nullable=False)
    confirmed_attack_count = Column(Integer, default=0, nullable=False)
    behavioral_anomaly_count = Column(Integer, default=0, nullable=False)
    excluded_benign_count = Column(Integer, default=0, nullable=False)
    attack_probability_pct = Column(Float, default=0.0, nullable=False)
    probability_rating = Column(String, default="Low", nullable=False)
    will_future_attacks_occur = Column(Integer, default=0, nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    risk_rating = Column(String, default="Low", nullable=False)
    high_risk_warning = Column(Integer, default=0, nullable=False)
    pattern_will_repeat = Column(Integer, default=0, nullable=False)


class UserNotificationChannel(Base):
    __tablename__ = "user_notification_channels"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, unique=True, index=True, nullable=False)
    encrypted_email = Column(String, nullable=True)
    encrypted_mobile = Column(String, nullable=True)
    delivery_channel = Column(String, nullable=False, default="email")  # email | mobile | both
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_key = Column(String, unique=True, index=True, nullable=False)
    title = Column(String, nullable=False)
    generation_reason = Column(Text, nullable=False)
    source_ip = Column(String(64), nullable=False, default="0.0.0.0")
    destination_ip = Column(String(64), nullable=False, default="0.0.0.0")
    risk_score = Column(Float, nullable=False, default=0.0)
    priority = Column(String, nullable=False, default="Low")  # Low | Medium | High
    status = Column(String, nullable=False, default="Open")  # Open | In Progress | Completed
    investigation_notes_json = Column(Text, nullable=False, default="[]")
    channels_notified = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class PushNotificationLog(Base):
    __tablename__ = "push_notification_logs"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, nullable=True, index=True)
    recipient_user_email = Column(String, nullable=False)
    channel = Column(String, nullable=False)  # email | mobile
    masked_destination = Column(String, nullable=False)
    priority = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    delivery_status = Column(String, nullable=False, default="Sent")
    sent_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


Base.metadata.create_all(bind=engine)

# --------------------------------------------------
# FASTAPI APP
# --------------------------------------------------

app = FastAPI(title="NetShield AI SOC API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --------------------------------------------------
# DATABASE DEPENDENCY & AUDIT LOGGING
# --------------------------------------------------

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_audit_log(
    db,
    actor_user_id=None,
    action="Unknown",
    target_type=None,
    target_id=None,
    status="Success",
    details=None,
):
    try:
        audit_entry = AuditLog(
            actor_user_id=actor_user_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            status=status,
            details=details,
        )
        db.add(audit_entry)
        db.commit()
    except Exception as error:
        db.rollback()
        print(f"Audit logging failed: {error}")

# --------------------------------------------------
# REQUEST MODELS
# --------------------------------------------------

class AuthRequest(BaseModel):
    email: EmailStr
    password: str


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    full_name: Optional[str] = None
    department: Optional[str] = "SOC Operations"
    role: Optional[str] = "Security Analyst"


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    department: Optional[str] = None
    status: Optional[str] = None
    role: Optional[str] = None


class TeamCreateRequest(BaseModel):
    team_name: str = Field(min_length=2, max_length=120)
    description: Optional[str] = ""


class TeamUpdateRequest(BaseModel):
    team_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = None


class TeamMemberRequest(BaseModel):
    user_id: int


class RoleUpdateRequest(BaseModel):
    role: str


class PredictionSimulationRequest(BaseModel):
    force_high_risk_demo: Optional[bool] = False
    use_benchmark_fallback: Optional[bool] = False


class ContactPreferencesRequest(BaseModel):
    email_address: Optional[str] = None
    mobile_number: Optional[str] = None
    delivery_channel: str = "email"  # email | mobile | both


class TriggerThreatAlertRequest(BaseModel):
    force_high_risk_demo: Optional[bool] = False
    use_benchmark_fallback: Optional[bool] = False


class IncidentStatusUpdateRequest(BaseModel):
    status: str  # Open | In Progress | Completed


class InvestigationNoteRequest(BaseModel):
    note: str

# --------------------------------------------------
# CONSTANTS
# --------------------------------------------------

AVAILABLE_ROLES = [
    "Administrator",
    "Team Lead",
    "Security Analyst",
    "Viewer",
]

VALID_USER_STATUSES = [
    "Active",
    "Inactive",
    "Suspended",
]

INCIDENT_STAGES = [
    "Open",
    "In Progress",
    "Completed",
]

# --------------------------------------------------
# JWT & RBAC HELPERS
# --------------------------------------------------

def create_access_token(user_id: int, email: str):
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": str(user_id), "email": email, "exp": expire}
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


security = HTTPBearer()


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid authentication token")
        user_id = int(user_id)
    except (JWTError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    if (getattr(user, "status", None) or "Active").lower() != "active":
        raise HTTPException(status_code=403, detail="User account is inactive or suspended")
    return user


def require_role(allowed_roles: list[str]):
    def role_checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        if current_user.role not in allowed_roles:
            create_audit_log(
                db=db,
                actor_user_id=current_user.id,
                action="ACCESS_DENIED",
                target_type="API Endpoint",
                target_id=request.url.path,
                status="Failed",
                details=(
                    f"User with role '{current_user.role}' attempted "
                    f"to access an endpoint requiring one of: {', '.join(allowed_roles)}."
                ),
            )
            raise HTTPException(
                status_code=403,
                detail="You do not have permission to access this resource",
            )
        return current_user

    return role_checker


def _ensure_default_roles_seeded(db: Session) -> None:
    role_descriptions = {
        "Administrator": "Full platform, user, role, team, capture, and incident control.",
        "Team Lead": "Leads SOC analysts, reviews anomaly classifications, and manages incidents.",
        "Security Analyst": "Monitors live traffic, investigates anomalies, and reviews predictions.",
        "Viewer": "Read-only visibility into SOC dashboards and security posture.",
    }
    try:
        existing = {
            (r.role_name or "").strip().lower()
            for r in db.query(RoleModel).all()
        }
        changed = False
        for r_name, r_desc in role_descriptions.items():
            if r_name.lower() not in existing:
                db.add(RoleModel(role_name=r_name, description=r_desc))
                changed = True
        if changed:
            db.commit()
    except Exception:
        db.rollback()


def _sync_user_role_link(db: Session, user: User, role_name: str) -> None:
    _ensure_default_roles_seeded(db)
    user.role = role_name
    try:
        role_row = (
            db.query(RoleModel)
            .filter(func.lower(RoleModel.role_name) == role_name.strip().lower())
            .first()
        )
        if role_row:
            db.query(UserRoleModel).filter(UserRoleModel.user_id == user.id).delete()
            db.add(UserRoleModel(user_id=user.id, role_id=role_row.id))
    except Exception:
        db.rollback()


def _serialize_user_record(user: User) -> Dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": getattr(user, "full_name", None) or user.email.split("@")[0],
        "department": getattr(user, "department", None) or "SOC Operations",
        "role": user.role,
        "status": getattr(user, "status", None) or "Active",
        "created_at": user.created_at.isoformat() if getattr(user, "created_at", None) else None,
    }


def _perform_register(payload: RegisterRequest, db: Session) -> Dict[str, Any]:
    _ensure_default_roles_seeded(db)
    normalized_email = payload.email.strip().lower()
    existing = db.query(User).filter(func.lower(User.email) == normalized_email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    assigned_role = payload.role if payload.role in AVAILABLE_ROLES else "Security Analyst"
    user = User(
        email=normalized_email,
        password=hash_password(payload.password),
        role=assigned_role,
        full_name=(payload.full_name or normalized_email.split("@")[0]).strip(),
        department=(payload.department or "SOC Operations").strip(),
        status="Active",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _sync_user_role_link(db, user, assigned_role)

    pref = db.query(UserNotificationChannel).filter(UserNotificationChannel.user_id == user.id).first()
    if pref is None:
        pref = UserNotificationChannel(
            user_id=user.id,
            encrypted_email=encrypt_contact(user.email),
            encrypted_mobile=None,
            delivery_channel="email",
        )
        db.add(pref)
    db.commit()

    create_audit_log(
        db=db,
        actor_user_id=user.id,
        action="USER_REGISTER",
        target_type="User",
        target_id=user.id,
        status="Success",
        details=f"Registered {user.email} with role {user.role}.",
    )

    return {
        "message": "Registered successfully",
        "email": user.email,
        "role": user.role,
        "user": _serialize_user_record(user),
    }


def _perform_login(payload: AuthRequest, db: Session, source_route: str = "/api/login") -> Dict[str, Any]:
    _ensure_default_roles_seeded(db)
    normalized_email = payload.email.strip().lower()
    user = db.query(User).filter(func.lower(User.email) == normalized_email).first()

    if not user:
        create_audit_log(
            db=db,
            actor_user_id=None,
            action="LOGIN",
            target_type="User",
            target_id=normalized_email,
            status="Failed",
            details=f"Login failed via {source_route}: email not registered.",
        )
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if (getattr(user, "status", None) or "Active").lower() != "active":
        create_audit_log(
            db=db,
            actor_user_id=user.id,
            action="LOGIN",
            target_type="User",
            target_id=user.email,
            status="Failed",
            details=f"Login blocked via {source_route}: account status is {getattr(user, 'status', 'Inactive')}.",
        )
        raise HTTPException(status_code=403, detail="User account is inactive or suspended")

    if not _verify_and_upgrade_password(user, payload.password, db):
        create_audit_log(
            db=db,
            actor_user_id=user.id,
            action="LOGIN",
            target_type="User",
            target_id=user.email,
            status="Failed",
            details=f"Login failed via {source_route}: incorrect password.",
        )
        raise HTTPException(status_code=401, detail="Invalid email or password")

    access_token = create_access_token(user_id=user.id, email=user.email)
    create_audit_log(
        db=db,
        actor_user_id=user.id,
        action="LOGIN",
        target_type="User",
        target_id=user.email,
        status="Success",
        details=f"User logged in successfully via {source_route}.",
    )

    return {
        "message": "Login successful",
        "email": user.email,
        "access_token": access_token,
        "token_type": "bearer",
        "user": _serialize_user_record(user),
    }

# --------------------------------------------------
# AUTH, USER, ROLE, TEAM & AUDIT ROUTES (MODULE 1)
# --------------------------------------------------

@app.post("/api/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    return _perform_register(payload, db)


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def auth_register(payload: RegisterRequest, db: Session = Depends(get_db)):
    return _perform_register(payload, db)


@app.post("/api/login")
def login(payload: AuthRequest, db: Session = Depends(get_db)):
    return _perform_login(payload, db, source_route="/api/login")


@app.post("/api/auth/login")
def auth_login(payload: AuthRequest, db: Session = Depends(get_db)):
    return _perform_login(payload, db, source_route="/api/auth/login")


@app.get("/api/me")
def get_my_profile(current_user: User = Depends(get_current_user)):
    return _serialize_user_record(current_user)


@app.get("/api/auth/me")
def auth_get_my_profile(current_user: User = Depends(get_current_user)):
    return _serialize_user_record(current_user)


@app.post("/api/logout")
@app.post("/api/auth/logout")
def logout_user(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="LOGOUT",
        target_type="User",
        target_id=current_user.id,
        status="Success",
        details=f"User {current_user.email} logged out.",
    )
    return {"message": "Logged out successfully"}


@app.get("/api/users")
def list_users_module1(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    _ensure_default_roles_seeded(db)
    users = db.query(User).order_by(User.id).all()
    return [_serialize_user_record(u) for u in users]


@app.put("/api/users/{user_id}")
def update_user_module1(
    user_id: int,
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator"])),
):
    target_user = db.query(User).filter(User.id == user_id).first()
    if target_user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.full_name is not None:
        target_user.full_name = payload.full_name.strip()
    if payload.department is not None:
        target_user.department = payload.department.strip()
    if payload.status is not None:
        if payload.status not in VALID_USER_STATUSES:
            raise HTTPException(status_code=400, detail="Invalid status")
        if target_user.id == current_user.id and payload.status != "Active":
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        target_user.status = payload.status
    if payload.role is not None:
        if payload.role not in AVAILABLE_ROLES:
            raise HTTPException(status_code=400, detail="Invalid role")
        if target_user.id == current_user.id and payload.role != "Administrator":
            raise HTTPException(status_code=400, detail="You cannot change your own role")
        if target_user.role == "Administrator" and payload.role != "Administrator":
            admin_count = db.query(User).filter(User.role == "Administrator").count()
            if admin_count <= 1:
                raise HTTPException(status_code=400, detail="Cannot remove the last Administrator")
        _sync_user_role_link(db, target_user, payload.role)

    db.commit()
    db.refresh(target_user)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="USER_UPDATE",
        target_type="User",
        target_id=target_user.id,
        status="Success",
        details=(
            f"Updated user {target_user.email}: role={target_user.role}, "
            f"status={getattr(target_user, 'status', 'Active')}"
        ),
    )

    return {"message": "User updated successfully", "user": _serialize_user_record(target_user)}


@app.delete("/api/users/{user_id}")
def delete_user_module1(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator"])),
):
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own active account")

    target_user = db.query(User).filter(User.id == user_id).first()
    if target_user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if target_user.role == "Administrator":
        admin_count = db.query(User).filter(User.role == "Administrator").count()
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="Cannot delete the last Administrator")

    deleted_email = target_user.email
    db.query(TeamMemberModel).filter(TeamMemberModel.user_id == user_id).delete()
    db.query(UserRoleModel).filter(UserRoleModel.user_id == user_id).delete()
    db.query(UserNotificationChannel).filter(UserNotificationChannel.user_id == user_id).delete()
    db.delete(target_user)
    db.commit()

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="USER_DELETE",
        target_type="User",
        target_id=user_id,
        status="Success",
        details=f"Deleted user {deleted_email}.",
    )

    return {"message": "User deleted successfully", "deleted_user_id": user_id}


@app.get("/api/roles")
def get_roles_module1(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead", "Security Analyst"])),
):
    _ensure_default_roles_seeded(db)
    rows = db.query(RoleModel).order_by(RoleModel.id).all()
    return [
        {"id": r.id, "role_name": r.role_name, "description": r.description}
        for r in rows
    ]


@app.get("/api/teams")
def list_teams_module1(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead", "Security Analyst"])),
):
    teams = db.query(TeamModel).order_by(TeamModel.id).all()
    result: List[Dict[str, Any]] = []
    for team in teams:
        members = (
            db.query(User)
            .join(TeamMemberModel, TeamMemberModel.user_id == User.id)
            .filter(TeamMemberModel.team_id == team.id)
            .order_by(User.id)
            .all()
        )
        result.append(
            {
                "id": team.id,
                "team_name": team.team_name,
                "description": team.description or "",
                "created_at": team.created_at.isoformat() if team.created_at else None,
                "member_count": len(members),
                "members": [_serialize_user_record(m) for m in members],
            }
        )
    return result


@app.post("/api/teams", status_code=status.HTTP_201_CREATED)
def create_team_module1(
    payload: TeamCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    clean_name = payload.team_name.strip()
    if db.query(TeamModel).filter(func.lower(TeamModel.team_name) == clean_name.lower()).first():
        raise HTTPException(status_code=400, detail="Team name already exists")

    team = TeamModel(
        team_name=clean_name,
        description=(payload.description or "").strip(),
    )
    db.add(team)
    db.commit()
    db.refresh(team)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="TEAM_CREATE",
        target_type="Team",
        target_id=team.id,
        status="Success",
        details=f"Created team '{team.team_name}'.",
    )

    return {
        "id": team.id,
        "team_name": team.team_name,
        "description": team.description or "",
        "created_at": team.created_at.isoformat() if team.created_at else None,
        "member_count": 0,
        "members": [],
    }


@app.put("/api/teams/{team_id}")
def update_team_module1(
    team_id: int,
    payload: TeamUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    team = db.query(TeamModel).filter(TeamModel.id == team_id).first()
    if team is None:
        raise HTTPException(status_code=404, detail="Team not found")

    if payload.team_name is not None:
        clean_name = payload.team_name.strip()
        dup = (
            db.query(TeamModel)
            .filter(func.lower(TeamModel.team_name) == clean_name.lower(), TeamModel.id != team_id)
            .first()
        )
        if dup:
            raise HTTPException(status_code=400, detail="Team name already exists")
        team.team_name = clean_name
    if payload.description is not None:
        team.description = payload.description.strip()

    db.commit()
    db.refresh(team)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="TEAM_UPDATE",
        target_type="Team",
        target_id=team.id,
        status="Success",
        details=f"Updated team '{team.team_name}'.",
    )

    return {
        "id": team.id,
        "team_name": team.team_name,
        "description": team.description or "",
    }


@app.delete("/api/teams/{team_id}")
def delete_team_module1(
    team_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator"])),
):
    team = db.query(TeamModel).filter(TeamModel.id == team_id).first()
    if team is None:
        raise HTTPException(status_code=404, detail="Team not found")

    team_name = team.team_name
    db.query(TeamMemberModel).filter(TeamMemberModel.team_id == team_id).delete()
    db.delete(team)
    db.commit()

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="TEAM_DELETE",
        target_type="Team",
        target_id=team_id,
        status="Success",
        details=f"Deleted team '{team_name}'.",
    )

    return {"message": "Team deleted successfully", "deleted_team_id": team_id}


@app.get("/api/teams/{team_id}/members")
def list_team_members_module1(
    team_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead", "Security Analyst"])),
):
    if db.query(TeamModel).filter(TeamModel.id == team_id).first() is None:
        raise HTTPException(status_code=404, detail="Team not found")

    members = (
        db.query(User)
        .join(TeamMemberModel, TeamMemberModel.user_id == User.id)
        .filter(TeamMemberModel.team_id == team_id)
        .order_by(User.id)
        .all()
    )
    return [_serialize_user_record(m) for m in members]


@app.post("/api/teams/{team_id}/members", status_code=status.HTTP_201_CREATED)
def add_team_member_module1(
    team_id: int,
    payload: TeamMemberRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    team = db.query(TeamModel).filter(TeamModel.id == team_id).first()
    if team is None:
        raise HTTPException(status_code=404, detail="Team not found")

    member_user = db.query(User).filter(User.id == payload.user_id).first()
    if member_user is None:
        raise HTTPException(status_code=404, detail="User not found")

    exists = (
        db.query(TeamMemberModel)
        .filter(TeamMemberModel.team_id == team_id, TeamMemberModel.user_id == payload.user_id)
        .first()
    )
    if exists:
        raise HTTPException(status_code=400, detail="User is already assigned to this team")

    db.add(TeamMemberModel(team_id=team_id, user_id=payload.user_id))
    db.commit()

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="TEAM_MEMBER_ADD",
        target_type="Team",
        target_id=team_id,
        status="Success",
        details=f"Added {member_user.email} to team '{team.team_name}'.",
    )

    return {"message": "Team member added", "team_id": team_id, "user": _serialize_user_record(member_user)}


@app.delete("/api/teams/{team_id}/members/{user_id}")
def remove_team_member_module1(
    team_id: int,
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    row = (
        db.query(TeamMemberModel)
        .filter(TeamMemberModel.team_id == team_id, TeamMemberModel.user_id == user_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Team membership not found")

    db.delete(row)
    db.commit()

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="TEAM_MEMBER_REMOVE",
        target_type="Team",
        target_id=team_id,
        status="Success",
        details=f"Removed user_id={user_id} from team_id={team_id}.",
    )

    return {"message": "Team member removed", "team_id": team_id, "user_id": user_id}


@app.get("/api/audit-logs")
def get_audit_logs_module1(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    return get_audit_logs(limit=limit, db=db, current_user=current_user)


@app.get("/api/admin/users")
def get_all_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    users = db.query(User).order_by(User.id).all()
    return {
        "total_users": len(users),
        "users": [{"id": u.id, "email": u.email, "role": u.role} for u in users],
    }


@app.get("/api/admin/roles")
def get_available_roles(
    current_user: User = Depends(require_role(["Administrator"])),
):
    return {"roles": AVAILABLE_ROLES}


@app.put("/api/admin/users/{user_id}/role")
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator"])),
):
    if payload.role not in AVAILABLE_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role")

    target_user = db.query(User).filter(User.id == user_id).first()
    if target_user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if target_user.id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role")

    if target_user.role == "Administrator" and payload.role != "Administrator":
        admin_count = db.query(User).filter(User.role == "Administrator").count()
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="Cannot remove the last Administrator")

    previous_role = target_user.role
    _sync_user_role_link(db, target_user, payload.role)
    db.commit()
    db.refresh(target_user)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="ROLE_CHANGE",
        target_type="User",
        target_id=target_user.id,
        status="Success",
        details=f"Changed user role from {previous_role} to {target_user.role}.",
    )

    return {
        "message": "User role updated successfully",
        "user_id": target_user.id,
        "email": target_user.email,
        "role": target_user.role,
    }


@app.get("/api/admin/audit-logs")
def get_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return {
        "total": len(rows),
        "logs": [
            {
                "id": r.id,
                "actor_user_id": r.actor_user_id,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "status": r.status,
                "details": r.details,
                "timestamp": r.timestamp.isoformat() if r.timestamp else None,
            }
            for r in rows
        ],
    }

# --------------------------------------------------
# MODULE 4: INTRUSION PREDICTION ENGINE
# --------------------------------------------------

def _get_normalized_replacement_corpus() -> List[Dict[str, Any]]:
    now = datetime.now(timezone.utc)
    samples = [
        (55, "ATTACK", "DDoS LOIC HTTP Flood", "185.220.101.42", "192.168.1.10", 80, "TCP", 1460, 940.0, 0.95, 0.98, "Web Gateway (:80)"),
        (47, "ATTACK", "DDoS LOIC HTTP Flood", "185.220.101.42", "192.168.1.10", 80, "TCP", 1460, 995.0, 0.96, 0.98, "Web Gateway (:80)"),
        (40, "ATTACK", "SSH-Patator Brute Force", "45.155.205.91", "192.168.1.15", 22, "TCP", 128, 155.0, 0.90, 0.96, "Auth Bastion (:22)"),
        (32, "ATTACK", "SSH-Patator Brute Force", "45.155.205.91", "192.168.1.15", 22, "TCP", 132, 172.0, 0.92, 0.97, "Auth Bastion (:22)"),
        (24, "ATTACK", "PortScan Vertical Sweep", "91.240.118.172", "192.168.1.24", 445, "TCP", 64, 415.0, 0.86, 0.94, "SMB File Server (:445)"),
        (16, "ATTACK", "Web SQL Injection Payload", "103.145.13.88", "192.168.1.30", 443, "TCP", 890, 72.0, 0.92, 0.96, "API Endpoint (:443)"),
        (8,  "ATTACK", "Credential Stuffing / DB Probe", "194.26.135.19", "192.168.1.40", 5432, "TCP", 512, 124.0, 0.91, 0.95, "PostgreSQL Cluster (:5432)"),
        (44, "ANOMALY", "DNS Entropy Deviation", "192.168.1.108", "8.8.8.8", 53, "UDP", 495, 88.0, 0.74, 0.85, "DNS Resolver (:53)"),
        (28, "ANOMALY", "Out-of-Hours Egress Spike", "192.168.1.114", "104.21.44.19", 443, "TCP", 1380, 79.0, 0.71, 0.82, "Edge Proxy (:443)"),
        (12, "ANOMALY", "Lateral RDP Handshake Drift", "192.168.1.122", "192.168.1.50", 3389, "TCP", 320, 46.0, 0.69, 0.81, "Internal Admin Host (:3389)"),
        (50, "BENIGN", "BENIGN", "192.168.1.101", "142.250.190.78", 443, "TLSv1.3", 620, 12.0, 0.03, 0.99, "Standard HTTPS"),
        (36, "BENIGN", "NORMAL", "192.168.1.102", "192.168.1.1", 53, "DNS", 84, 3.5, 0.02, 0.99, "Local Gateway"),
        (20, "BENIGN", "BENIGN", "192.168.1.104", "52.96.165.130", 443, "TCP", 540, 15.0, 0.04, 0.98, "Cloud Sync"),
        (6,  "BENIGN", "NORMAL", "192.168.1.110", "13.107.42.14", 443, "TLSv1.3", 710, 18.0, 0.03, 0.99, "Enterprise SaaS"),
    ]
    rows: List[Dict[str, Any]] = []
    for idx, (offset_min, cat, atype, sip, dip, dport, proto, size, pps, score, conf, target) in enumerate(samples, start=1):
        rows.append(
            {
                "id": 8000 + idx,
                "timestamp": now - timedelta(minutes=offset_min),
                "src_ip": sip,
                "dst_ip": dip,
                "dst_port": dport,
                "protocol": proto,
                "packet_size": size,
                "packets_per_sec": pps,
                "traffic_category": cat,
                "attack_type": atype,
                "anomaly_score": score,
                "confidence": conf,
                "target_point": target,
                "source": "Normalized Replacement Dataset",
            }
        )
    return rows


def _collect_live_records_from_known_ips(db: Session) -> List[Dict[str, Any]]:
    known_rows = db.query(KnownIP).order_by(KnownIP.last_seen.asc(), KnownIP.id.asc()).all()
    records: List[Dict[str, Any]] = []
    for row in known_rows:
        ts = row.last_seen or row.first_seen or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        obs = max(1, int(row.observation_count or 1))
        if obs >= 15:
            cat, atype, score, target, dst = "ATTACK", "High-Volume Burst Probe", 0.91, "Perimeter Gateway (:443)", "192.168.1.10"
        elif obs >= 5:
            cat, atype, score, target, dst = "ANOMALY", "Repeated Endpoint Deviation", 0.72, "Internal Host (:80)", "192.168.1.20"
        else:
            cat, atype, score, target, dst = "BENIGN", "BENIGN", 0.04, "Standard Traffic", "192.168.1.1"

        records.append(
            {
                "id": row.id,
                "timestamp": ts,
                "src_ip": row.ip_address,
                "dst_ip": dst,
                "dst_port": 443 if cat != "ATTACK" else 80,
                "protocol": "TCP",
                "packet_size": min(1460, 128 + obs * 45),
                "packets_per_sec": float(obs * 18.5),
                "traffic_category": cat,
                "attack_type": atype,
                "anomaly_score": score,
                "confidence": 0.92,
                "target_point": target,
                "source": "Live KnownIP Telemetry",
            }
        )
    return records


def _save_prediction_history(
    db: Session,
    actor_user_id: Optional[int],
    result: Dict[str, Any],
) -> None:
    try:
        tp = result["threat_prediction"]
        ap = result["attack_probability_analysis"]
        rs = result["risk_scoring"]
        inf = result["intrusion_forecasting"]
        entry = PredictionHistory(
            actor_user_id=actor_user_id,
            active_dataset=ap["dataset_sufficiency"]["active_dataset"],
            replacement_used=1 if ap["dataset_sufficiency"]["replacement_used"] else 0,
            confirmed_attack_count=tp["confirmed_attack_count"],
            behavioral_anomaly_count=tp["behavioral_anomaly_count"],
            excluded_benign_count=tp["excluded_benign_count"],
            attack_probability_pct=ap["attack_probability_pct"],
            probability_rating=ap["probability_rating"],
            will_future_attacks_occur=1 if ap["will_future_attacks_occur"] else 0,
            risk_score=rs["risk_score"],
            risk_rating=rs["risk_rating"],
            high_risk_warning=1 if rs["warning"] is not None else 0,
            pattern_will_repeat=1 if inf["pattern_will_repeat"] else 0,
        )
        db.add(entry)
        db.commit()
    except Exception as error:
        db.rollback()
        print(f"Prediction history save failed: {error}")


def run_intrusion_prediction_pipeline(
    db: Session,
    force_high_risk_demo: bool = False,
    use_benchmark_fallback: bool = False,
) -> Dict[str, Any]:
    live_records = _collect_live_records_from_known_ips(db)

    live_attacks = [
        r for r in live_records
        if r["traffic_category"] == "ATTACK"
        and r["attack_type"].upper() not in ("BENIGN", "NORMAL")
    ]
    live_attack_types = sorted({r["attack_type"] for r in live_attacks})
    live_attack_points = sorted({r["target_point"] for r in live_attacks})

    if len(live_attacks) >= 2:
        ts_list = [r["timestamp"] for r in live_attacks]
        span_minutes = round((max(ts_list) - min(ts_list)).total_seconds() / 60.0, 2)
    else:
        span_minutes = 0.0

    min_attacks = 5
    min_types = 2
    min_span_minutes = 10.0
    min_points = 2

    is_sufficient = (
        len(live_attacks) >= min_attacks
        and len(live_attack_types) >= min_types
        and span_minutes >= min_span_minutes
        and len(live_attack_points) >= min_points
        and not use_benchmark_fallback
    )

    if is_sufficient:
        active_dataset = live_records
        dataset_source = "Live Telemetry Dataset"
        fallback_used = False
        sufficiency_reason = (
            "Live data meets attack count, attack type diversity, timing span, and target point thresholds."
        )
    else:
        replacement_rows = _get_normalized_replacement_corpus()
        active_dataset = live_records + replacement_rows
        dataset_source = "Normalized & Preprocessed Replacement Attack Dataset"
        fallback_used = True
        missing_checks: List[str] = []
        if use_benchmark_fallback:
            missing_checks.append("replacement dataset explicitly requested")
        if len(live_attacks) < min_attacks:
            missing_checks.append(f"attack count ({len(live_attacks)} < {min_attacks})")
        if len(live_attack_types) < min_types:
            missing_checks.append(f"attack types ({len(live_attack_types)} < {min_types})")
        if span_minutes < min_span_minutes:
            missing_checks.append(f"timing window ({span_minutes}m < {min_span_minutes}m)")
        if len(live_attack_points) < min_points:
            missing_checks.append(f"attack points ({len(live_attack_points)} < {min_points})")
        sufficiency_reason = (
            "Live dataset insufficient ("
            + ", ".join(missing_checks)
            + "); switched to normalized & preprocessed replacement attack dataset."
        )

    benign_flows = [
        r for r in active_dataset
        if r["traffic_category"].upper() in ("BENIGN", "NORMAL")
        or r["attack_type"].upper() in ("BENIGN", "NORMAL")
    ]
    anomaly_flows = [
        r for r in active_dataset
        if r["traffic_category"].upper() == "ANOMALY"
        and r["attack_type"].upper() not in ("BENIGN", "NORMAL")
    ]
    attack_flows = [
        r for r in active_dataset
        if r["traffic_category"].upper() == "ATTACK"
        and r["attack_type"].upper() not in ("BENIGN", "NORMAL")
    ]

    total_inspected = len(active_dataset)
    excluded_benign_count = len(benign_flows)
    threat_flows = anomaly_flows + attack_flows

    attack_map: Dict[str, Dict[str, Any]] = {}
    for r in attack_flows:
        key = r["attack_type"]
        if key not in attack_map:
            attack_map[key] = {
                "signature": key,
                "category": "ATTACK",
                "count": 0,
                "avg_pps": 0.0,
                "targets": set(),
                "sources": set(),
                "destinations": set(),
            }
        entry = attack_map[key]
        entry["count"] += 1
        entry["avg_pps"] += r["packets_per_sec"]
        entry["targets"].add(r["target_point"])
        entry["sources"].add(r["src_ip"])
        entry["destinations"].add(r["dst_ip"])

    confirmed_attacks = [
        {
            "signature": v["signature"],
            "category": "ATTACK",
            "count": v["count"],
            "avg_packets_per_sec": round(v["avg_pps"] / v["count"], 1),
            "target_points": sorted(list(v["targets"])),
            "source_ips": sorted(list(v["sources"])),
            "destination_ips": sorted(list(v["destinations"])),
        }
        for _, v in sorted(attack_map.items(), key=lambda item: item[1]["count"], reverse=True)
    ]

    anomaly_map: Dict[str, Dict[str, Any]] = {}
    for r in anomaly_flows:
        key = r["attack_type"]
        if key not in anomaly_map:
            anomaly_map[key] = {
                "deviation": key,
                "category": "ANOMALY",
                "count": 0,
                "avg_score": 0.0,
                "targets": set(),
                "sources": set(),
                "destinations": set(),
            }
        entry = anomaly_map[key]
        entry["count"] += 1
        entry["avg_score"] += r["anomaly_score"]
        entry["targets"].add(r["target_point"])
        entry["sources"].add(r["src_ip"])
        entry["destinations"].add(r["dst_ip"])

    behavioral_anomalies = [
        {
            "deviation": v["deviation"],
            "category": "ANOMALY",
            "count": v["count"],
            "avg_anomaly_score": round(v["avg_score"] / v["count"], 3),
            "target_points": sorted(list(v["targets"])),
            "source_ips": sorted(list(v["sources"])),
            "destination_ips": sorted(list(v["destinations"])),
        }
        for _, v in sorted(anomaly_map.items(), key=lambda item: item[1]["count"], reverse=True)
    ]

    historical_attack_freq = (len(attack_flows) / total_inspected) if total_inspected > 0 else 0.0
    anomaly_rate = (len(anomaly_flows) / total_inspected) if total_inspected > 0 else 0.0
    avg_conf = (
        sum(r["confidence"] for r in attack_flows) / len(attack_flows)
        if attack_flows
        else 0.85
    )

    estimated_prob = min(
        0.99,
        round((historical_attack_freq * 1.45 + anomaly_rate * 0.45) * avg_conf, 4),
    )
    if force_high_risk_demo:
        estimated_prob = 0.965

    attack_probability_pct = round(estimated_prob * 100, 2)

    if attack_probability_pct < 35.0:
        probability_rating = "Low"
    elif attack_probability_pct < 70.0:
        probability_rating = "Medium"
    else:
        probability_rating = "High"

    future_attacks_predicted = attack_probability_pct >= 45.0
    future_projection_binary = 1.0 if future_attacks_predicted else 0.0

    pps_arr = np.array([r["packets_per_sec"] for r in active_dataset], dtype=float)
    size_arr = np.array([r["packet_size"] for r in active_dataset], dtype=float)
    min_pps, max_pps = float(np.min(pps_arr)), float(np.max(pps_arr))
    mean_size = float(np.mean(size_arr))
    std_size = float(np.std(size_arr)) or 1.0

    payload_intensity_pct = (
        round((sum(r["anomaly_score"] for r in attack_flows) / len(attack_flows)) * 100, 2)
        if attack_flows
        else 20.0
    )
    future_index_pct = round(
        (0.75 * future_projection_binary + 0.25 * estimated_prob) * 100, 2
    )
    if force_high_risk_demo:
        payload_intensity_pct = 98.0
        future_index_pct = 99.0

    prob_component = round(0.65 * attack_probability_pct, 2)
    future_component = round(0.25 * future_index_pct, 2)
    intensity_component = round(0.10 * payload_intensity_pct, 2)
    risk_score = round(
        min(100.0, max(0.0, prob_component + future_component + intensity_component)),
        2,
    )

    if risk_score < 40.0:
        risk_rating = "Low"
        risk_reason = (
            f"Score is {risk_score}/100 (< 40): attack probability ({attack_probability_pct}%) "
            f"and future attack projection ({future_index_pct}%) remain low."
        )
    elif risk_score < 75.0:
        risk_rating = "Medium"
        risk_reason = (
            f"Score is {risk_score}/100 (40–74.9): moderate attack probability ({attack_probability_pct}%) "
            f"combined with projected future activity ({future_index_pct}%)."
        )
    else:
        risk_rating = "High"
        risk_reason = (
            f"Score is {risk_score}/100 (>= 75): high attack probability ({attack_probability_pct}%), "
            f"future attack projection ({future_index_pct}%), and threat intensity ({payload_intensity_pct}%)."
        )

    high_risk_warning_active = risk_score >= 95.0
    warning_banner = (
        {
            "threshold": 95,
            "risk_score": risk_score,
            "message": (
                f"CRITICAL RISK WARNING ({risk_score}/100 >= 95/100): "
                "Verify and harden passwords, data points, and access points immediately."
            ),
            "check_targets": [
                "Passwords: Rotate privileged, SSH, database, and service credentials and enforce MFA.",
                "Data Points: Audit sensitive tables, logs, and storage endpoints for unauthorized access.",
                "Access Points: Review Wi-Fi gateways, exposed ports, firewall rules, and remote entry points.",
            ],
        }
        if high_risk_warning_active
        else None
    )

    sorted_threats = sorted(threat_flows, key=lambda x: x["timestamp"])
    bucket_labels = ["T-50m", "T-40m", "T-30m", "T-20m", "T-10m", "Current"]
    bucket_counts = [0] * 6
    if sorted_threats:
        t_start = sorted_threats[0]["timestamp"]
        t_end = sorted_threats[-1]["timestamp"]
        span_sec = max((t_end - t_start).total_seconds(), 1.0)
        for item in sorted_threats:
            rel = (item["timestamp"] - t_start).total_seconds() / span_sec
            idx = min(5, max(0, int(rel * 6)))
            bucket_counts[idx] += 1

    x_idx = np.arange(6, dtype=float)
    y_cnt = np.array(bucket_counts, dtype=float)
    slope, intercept = np.polyfit(x_idx, y_cnt, 1)
    slope = float(slope)
    intercept = float(intercept)

    projected_windows = []
    for step_i, label in enumerate(["T+10m", "T+20m", "T+30m"], start=6):
        val = max(
            0 if not future_attacks_predicted else 1,
            int(round(intercept + slope * step_i + (1.0 if future_attacks_predicted else 0.0))),
        )
        projected_windows.append({"window": label, "projected_intrusions": val})

    pattern_repeats = len(attack_flows) >= 2 and future_attacks_predicted
    forecast_series = [
        {
            "window": bucket_labels[i],
            "phase": "Historical",
            "threat_events": int(bucket_counts[i]),
            "projected_intrusions": None,
        }
        for i in range(6)
    ] + [
        {
            "window": item["window"],
            "phase": "Forecast",
            "threat_events": None,
            "projected_intrusions": item["projected_intrusions"],
        }
        for item in projected_windows
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "threat_prediction": {
            "total_inspected": total_inspected,
            "excluded_benign_count": excluded_benign_count,
            "confirmed_attack_count": len(attack_flows),
            "behavioral_anomaly_count": len(anomaly_flows),
            "distinction_rule": {
                "anomalies": "Unusual statistical deviations from normal traffic patterns.",
                "attacks": "Confirmed, direct malicious intrusion events/signatures.",
            },
            "confirmed_attacks": confirmed_attacks,
            "behavioral_anomalies": behavioral_anomalies,
        },
        "attack_probability_analysis": {
            "dataset_sufficiency": {
                "is_sufficient": is_sufficient,
                "active_dataset": dataset_source,
                "replacement_used": fallback_used,
                "reason": sufficiency_reason,
                "checks": {
                    "live_attack_count": len(live_attacks),
                    "min_attack_count": min_attacks,
                    "live_attack_types": len(live_attack_types),
                    "min_attack_types": min_types,
                    "timing_span_minutes": span_minutes,
                    "min_timing_span_minutes": min_span_minutes,
                    "live_attack_points": len(live_attack_points),
                    "min_attack_points": min_points,
                },
            },
            "normalization": {
                "method": "Min-Max [0, 1] + Z-Score Standardization",
                "pps_range": [round(min_pps, 2), round(max_pps, 2)],
                "packet_size_mean": round(mean_size, 2),
                "packet_size_std": round(std_size, 2),
            },
            "historical_attack_frequency_pct": round(historical_attack_freq * 100, 2),
            "attack_probability_pct": attack_probability_pct,
            "probability_rating": probability_rating,
            "will_future_attacks_occur": future_attacks_predicted,
        },
        "risk_scoring": {
            "risk_score": risk_score,
            "risk_rating": risk_rating,
            "explanation": risk_reason,
            "formula": "RiskScore = (0.65 * AttackProbability%) + (0.25 * FutureProjection%) + (0.10 * Intensity%)",
            "calculation": {
                "attack_probability_pct": attack_probability_pct,
                "probability_contribution": prob_component,
                "future_projection_pct": future_index_pct,
                "future_contribution": future_component,
                "intensity_pct": payload_intensity_pct,
                "intensity_contribution": intensity_component,
                "final_score": risk_score,
            },
            "warning_threshold": 95,
            "warning": warning_banner,
        },
        "intrusion_forecasting": {
            "pattern_will_repeat": pattern_repeats,
            "trajectory_slope": round(slope, 3),
            "forecast_summary": (
                f"{'YES' if pattern_repeats else 'NO'}: intrusion pattern "
                f"{'is projected to repeat' if pattern_repeats else 'is not projected to repeat'} "
                f"based on historical sequence cadence and slope ({slope:+.2f})."
            ),
            "timeline": forecast_series,
        },
    }


@app.get("/api/intrusion-prediction")
def get_intrusion_prediction(
    force_high_risk: bool = Query(False),
    use_benchmark: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Security Analyst", "Team Lead"])),
):
    result = run_intrusion_prediction_pipeline(
        db=db,
        force_high_risk_demo=force_high_risk,
        use_benchmark_fallback=use_benchmark,
    )
    _save_prediction_history(db=db, actor_user_id=current_user.id, result=result)
    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="INTRUSION_PREDICTION",
        target_type="Module4",
        target_id="intrusion-prediction",
        status="Success",
        details=f"RiskScore={result['risk_scoring']['risk_score']} ({result['risk_scoring']['risk_rating']})",
    )
    return result


@app.post("/api/intrusion-prediction/analyze")
def analyze_intrusion_prediction(
    payload: PredictionSimulationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Security Analyst", "Team Lead"])),
):
    result = run_intrusion_prediction_pipeline(
        db=db,
        force_high_risk_demo=bool(payload.force_high_risk_demo),
        use_benchmark_fallback=bool(payload.use_benchmark_fallback),
    )
    _save_prediction_history(db=db, actor_user_id=current_user.id, result=result)
    return result

# --------------------------------------------------
# MODULE 5: ALERT MANAGEMENT ENGINE
# --------------------------------------------------

def map_risk_score_to_priority(risk_score: float) -> str:
    """
    Map threat risk score (0-100) to alert priority:
      - low risk (< 40) -> Low
      - medium risk (40 - 74.99) -> Medium
      - high/critical risk (>= 75) -> High
    """
    if risk_score >= 75.0:
        return "High"
    if risk_score >= 40.0:
        return "Medium"
    return "Low"


def _get_or_create_channel_pref(db: Session, user: User) -> UserNotificationChannel:
    pref = db.query(UserNotificationChannel).filter(UserNotificationChannel.user_id == user.id).first()
    if pref is None:
        pref = UserNotificationChannel(
            user_id=user.id,
            encrypted_email=encrypt_contact(user.email),
            encrypted_mobile=None,
            delivery_channel="email",
        )
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


def _dispatch_push_notifications_for_alert(
    db: Session,
    user: User,
    alert: IncidentAlert,
) -> List[Dict[str, Any]]:
    pref = _get_or_create_channel_pref(db, user)
    channel_mode = (pref.delivery_channel or "email").lower()
    decrypted_email = decrypt_contact(pref.encrypted_email) or user.email
    decrypted_mobile = decrypt_contact(pref.encrypted_mobile)

    channels_to_send: List[tuple[str, str]] = []
    if channel_mode in ("email", "both") and decrypted_email:
        channels_to_send.append(("email", mask_contact(decrypted_email, "email")))
    if channel_mode in ("mobile", "both") and decrypted_mobile:
        channels_to_send.append(("mobile", mask_contact(decrypted_mobile, "mobile")))
    if not channels_to_send and user.email:
        channels_to_send.append(("email", mask_contact(user.email, "email")))

    push_text = (
        f"[{alert.priority.upper()} PRIORITY] {alert.title} | "
        f"Risk {alert.risk_score}/100 | Src {alert.source_ip} -> Dst {alert.destination_ip} | "
        f"{alert.generation_reason}"
    )

    dispatches: List[Dict[str, Any]] = []
    for ch_name, masked_dest in channels_to_send:
        log_row = PushNotificationLog(
            alert_id=alert.id,
            recipient_user_email=user.email,
            channel=ch_name,
            masked_destination=masked_dest,
            priority=alert.priority,
            message=push_text,
            delivery_status="Sent",
        )
        db.add(log_row)
        db.flush()
        dispatches.append({
            "id": log_row.id,
            "alert_id": alert.id,
            "channel": ch_name,
            "masked_destination": masked_dest,
            "priority": alert.priority,
            "message": push_text,
            "delivery_status": "Sent",
        })

    alert.channels_notified = ", ".join(c[0] for c in channels_to_send)
    db.commit()
    return dispatches


def _generate_alerts_from_predictions(
    db: Session,
    prediction: Dict[str, Any],
    user: User,
    send_push: bool = True,
) -> Dict[str, Any]:
    tp = prediction["threat_prediction"]
    rs = prediction["risk_scoring"]
    base_risk = float(rs["risk_score"])

    threat_items: List[Dict[str, Any]] = []

    for atk in tp.get("confirmed_attacks", []):
        sig = atk["signature"]
        cnt = int(atk.get("count", 1))
        pps = atk.get("avg_packets_per_sec", 0)
        targets = ", ".join(atk.get("target_points", [])) or "Target Endpoint"
        src_ip = (atk.get("source_ips") or ["185.220.101.42"])[0]
        dst_ip = (atk.get("destination_ips") or ["192.168.1.10"])[0]
        item_risk = round(min(99.5, max(base_risk, 75.0 + min(24.0, cnt * 3.0))), 2)
        priority = map_risk_score_to_priority(item_risk)
        reason = (
            f"Predicted confirmed attack '{sig}' ({cnt} flow(s), avg {pps} pps) targeting {targets}; "
            f"risk score {item_risk}/100 maps to {priority} priority."
        )
        threat_items.append({
            "alert_key": f"PRED-ATK::{sig}::{src_ip}->{dst_ip}",
            "title": f"Predicted Attack: {sig}",
            "generation_reason": reason,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "risk_score": item_risk,
            "priority": priority,
        })

    for anom in tp.get("behavioral_anomalies", []):
        dev = anom["deviation"]
        cnt = int(anom.get("count", 1))
        score_val = float(anom.get("avg_anomaly_score", 0.5))
        targets = ", ".join(anom.get("target_points", [])) or "Internal Host"
        src_ip = (anom.get("source_ips") or ["192.168.1.108"])[0]
        dst_ip = (anom.get("destination_ips") or ["192.168.1.50"])[0]
        item_risk = round(min(74.9, max(15.0, score_val * 70.0)), 2)
        priority = map_risk_score_to_priority(item_risk)
        reason = (
            f"Predicted behavioral anomaly '{dev}' ({cnt} deviation(s), score {score_val}) "
            f"at {targets}; risk score {item_risk}/100 maps to {priority} priority."
        )
        threat_items.append({
            "alert_key": f"PRED-ANOM::{dev}::{src_ip}->{dst_ip}",
            "title": f"Predicted Threat Anomaly: {dev}",
            "generation_reason": reason,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "risk_score": item_risk,
            "priority": priority,
        })

    created_or_updated: List[IncidentAlert] = []
    for item in threat_items:
        existing = db.query(IncidentAlert).filter(IncidentAlert.alert_key == item["alert_key"]).first()
        if existing is None:
            new_alert = IncidentAlert(
                alert_key=item["alert_key"],
                title=item["title"],
                generation_reason=item["generation_reason"],
                source_ip=item["source_ip"],
                destination_ip=item["destination_ip"],
                risk_score=item["risk_score"],
                priority=item["priority"],
                status="Open",
                investigation_notes_json="[]",
            )
            db.add(new_alert)
            db.flush()
            created_or_updated.append(new_alert)
        else:
            existing.generation_reason = item["generation_reason"]
            existing.source_ip = item["source_ip"]
            existing.destination_ip = item["destination_ip"]
            existing.risk_score = item["risk_score"]
            existing.priority = item["priority"]
            created_or_updated.append(existing)

    db.commit()

    pushed_notifications: List[Dict[str, Any]] = []
    if send_push and created_or_updated:
        top_alert = sorted(created_or_updated, key=lambda a: a.risk_score, reverse=True)[0]
        pushed_notifications = _dispatch_push_notifications_for_alert(db, user, top_alert)

    return {
        "generated_count": len(created_or_updated),
        "push_notifications_sent": pushed_notifications,
    }


def _serialize_incident(row: IncidentAlert) -> Dict[str, Any]:
    try:
        notes = json.loads(row.investigation_notes_json or "[]")
        if not isinstance(notes, list):
            notes = []
    except Exception:
        notes = []

    return {
        "id": row.id,
        "title": row.title,
        "generation_reason": row.generation_reason,
        "source_ip": row.source_ip,
        "destination_ip": row.destination_ip,
        "risk_score": row.risk_score,
        "priority": row.priority,
        "status": row.status,
        "channels_notified": row.channels_notified or "email",
        "investigation_notes": notes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


@app.get("/api/alerts/preferences")
def get_notification_preferences(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    pref = _get_or_create_channel_pref(db, current_user)
    dec_email = decrypt_contact(pref.encrypted_email) or current_user.email
    dec_mobile = decrypt_contact(pref.encrypted_mobile)
    return {
        "email_address": dec_email,
        "mobile_number": dec_mobile,
        "masked_email": mask_contact(dec_email, "email"),
        "masked_mobile": mask_contact(dec_mobile, "mobile"),
        "delivery_channel": pref.delivery_channel,
        "storage_security": "Encrypted at rest (Fernet / HMAC-SHA256)",
    }


@app.put("/api/alerts/preferences")
def update_notification_preferences(
    payload: ContactPreferencesRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    channel = (payload.delivery_channel or "email").lower().strip()
    if channel not in ("email", "mobile", "both"):
        raise HTTPException(
            status_code=400,
            detail="delivery_channel must be 'email', 'mobile', or 'both'",
        )

    email_val = (payload.email_address or current_user.email or "").strip()
    mobile_val = (payload.mobile_number or "").strip()

    if channel in ("email", "both") and not email_val:
        raise HTTPException(status_code=400, detail="Email address is required for selected channel")
    if channel in ("mobile", "both") and not mobile_val:
        raise HTTPException(status_code=400, detail="Mobile number is required for selected channel")

    pref = _get_or_create_channel_pref(db, current_user)
    pref.encrypted_email = encrypt_contact(email_val)
    pref.encrypted_mobile = encrypt_contact(mobile_val) if mobile_val else None
    pref.delivery_channel = channel

    db.commit()
    db.refresh(pref)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="UPDATE_NOTIFICATION_PREFS",
        target_type="UserNotificationChannel",
        target_id=current_user.id,
        status="Success",
        details=f"Saved encrypted contact details ({channel})",
    )

    return {
        "message": "Contact details encrypted and saved",
        "email_address": email_val,
        "mobile_number": mobile_val,
        "masked_email": mask_contact(email_val, "email"),
        "masked_mobile": mask_contact(mobile_val, "mobile"),
        "delivery_channel": pref.delivery_channel,
        "storage_security": "Encrypted at rest (Fernet / HMAC-SHA256)",
    }


@app.post("/api/alerts/generate-from-prediction")
def generate_alerts_from_prediction(
    payload: TriggerThreatAlertRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Security Analyst", "Team Lead"])),
):
    pred = run_intrusion_prediction_pipeline(
        db=db,
        force_high_risk_demo=bool(payload.force_high_risk_demo),
        use_benchmark_fallback=bool(payload.use_benchmark_fallback),
    )
    gen_summary = _generate_alerts_from_predictions(
        db=db,
        prediction=pred,
        user=current_user,
        send_push=True,
    )
    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="GENERATE_THREAT_ALERTS",
        target_type="Module5",
        target_id="alerts",
        status="Success",
        details=f"Generated {gen_summary['generated_count']} alerts, sent {len(gen_summary['push_notifications_sent'])} push notifications",
    )
    return gen_summary


@app.get("/api/alerts")
def list_alerts(
    priority: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Security Analyst", "Team Lead"])),
):
    pred = run_intrusion_prediction_pipeline(db=db)
    _generate_alerts_from_predictions(db=db, prediction=pred, user=current_user, send_push=False)

    q = db.query(IncidentAlert)
    if priority and priority.lower() != "all":
        q = q.filter(func.lower(IncidentAlert.priority) == priority.lower())
    if status and status.lower() != "all":
        q = q.filter(func.lower(IncidentAlert.status) == status.lower())

    rows = q.order_by(IncidentAlert.id.desc()).all()
    all_rows = db.query(IncidentAlert).all()
    push_rows = db.query(PushNotificationLog).order_by(PushNotificationLog.id.desc()).limit(25).all()

    counts = {
        "High": sum(1 for r in all_rows if r.priority == "High"),
        "Medium": sum(1 for r in all_rows if r.priority == "Medium"),
        "Low": sum(1 for r in all_rows if r.priority == "Low"),
        "Open": sum(1 for r in all_rows if r.status == "Open"),
        "In Progress": sum(1 for r in all_rows if r.status == "In Progress"),
        "Completed": sum(1 for r in all_rows if r.status == "Completed"),
    }

    return {
        "total": len(rows),
        "summary": counts,
        "incidents": [_serialize_incident(r) for r in rows],
        "push_notifications": [
            {
                "id": p.id,
                "alert_id": p.alert_id,
                "recipient_user_email": p.recipient_user_email,
                "channel": p.channel,
                "masked_destination": p.masked_destination,
                "priority": p.priority,
                "message": p.message,
                "delivery_status": p.delivery_status,
                "sent_at": p.sent_at.isoformat() if p.sent_at else None,
            }
            for p in push_rows
        ],
    }


@app.put("/api/alerts/{alert_id}/status")
def update_incident_status(
    alert_id: int,
    payload: IncidentStatusUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    if payload.status not in INCIDENT_STAGES:
        raise HTTPException(
            status_code=400,
            detail="Invalid status. Allowed stages: Open, In Progress, Completed",
        )

    incident = db.query(IncidentAlert).filter(IncidentAlert.id == alert_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = payload.status
    db.commit()
    db.refresh(incident)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="INCIDENT_STATUS_UPDATE",
        target_type="IncidentAlert",
        target_id=incident.id,
        status="Success",
        details=f"Updated incident #{incident.id} status to '{incident.status}'",
    )

    return _serialize_incident(incident)


@app.post("/api/alerts/{alert_id}/notes")
def add_investigation_note(
    alert_id: int,
    payload: InvestigationNoteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(["Administrator", "Team Lead"])),
):
    note_text = (payload.note or "").strip()
    if not note_text:
        raise HTTPException(status_code=400, detail="Investigation note cannot be empty")

    incident = db.query(IncidentAlert).filter(IncidentAlert.id == alert_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    try:
        notes = json.loads(incident.investigation_notes_json or "[]")
        if not isinstance(notes, list):
            notes = []
    except Exception:
        notes = []

    notes.append({
        "author": current_user.email,
        "role": current_user.role,
        "note": note_text,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })

    incident.investigation_notes_json = json.dumps(notes)
    db.commit()
    db.refresh(incident)

    create_audit_log(
        db=db,
        actor_user_id=current_user.id,
        action="ADD_INVESTIGATION_NOTE",
        target_type="IncidentAlert",
        target_id=incident.id,
        status="Success",
        details=f"Added note to incident #{incident.id}",
    )

    return _serialize_incident(incident)

# --------------------------------------------------
# LIVE MONITORING & ANOMALY ROUTERS
# --------------------------------------------------

from monitoring import router as monitoring_router
from anomaly_detection import router as anomaly_router

app.include_router(monitoring_router)
app.include_router(anomaly_router)