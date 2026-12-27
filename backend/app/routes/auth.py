import jwt
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, AuthSession, Role, User, UserRole
from app.schemas.auth import (
    LoginRequest,
    PasswordChangeRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    UserResponse,
)
from app.services.auth_service import login_user
from app.utils.dependencies import bearer_scheme, get_current_user
from app.utils.rate_limit import limiter
from app.utils.security import ALGORITHM, SECRET_KEY, hash_password, verify_password

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


def _format_auth_user(user: User) -> dict:
    return {
        "id": user.id,
        "full_name": user.full_name,
        "username": user.username,
        "email": user.email,
        "is_active": user.is_active,
        "roles": [item.role.role_name for item in user.user_roles],
    }


# REGISTER API
@router.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
def register(
    request: Request,
    data: RegisterRequest,
    db: Session = Depends(get_db),
):
    existing = (
        db.query(User)
        .filter((User.username == data.username) | (User.email == data.email.lower()))
        .first()
    )
    if existing:
        raise HTTPException(status_code=400, detail="Username or email already exists")

    default_role = db.query(Role).filter(Role.role_name == "VIEWER").first()
    if not default_role:
        default_role = Role(
            role_name="VIEWER",
            description="Read-only dashboard access and security statistics",
        )
        db.add(default_role)
        db.flush()

    new_user = User(
        full_name=data.full_name,
        username=data.username,
        email=data.email.lower(),
        password_hash=hash_password(data.password),
        is_active=True,
    )
    db.add(new_user)
    db.flush()

    db.add(UserRole(user_id=new_user.id, role_id=default_role.id))
    db.add(
        AuditLog(
            actor_user_id=new_user.id,
            action="USER_REGISTERED",
            target_type="USER",
            target_id=new_user.id,
            status="SUCCESS",
        )
    )
    db.commit()
    db.refresh(new_user)
    return _format_auth_user(new_user)


# LOGIN API
@router.post("/login")
@limiter.limit("10/minute")
def login(
    request: Request,
    data: LoginRequest,
    db: Session = Depends(get_db),
):
    result = login_user(db, data.identifier, data.password)

    if not result:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password",
        )

    user = result["user"]
    return {
        "message": "Login successful",
        "access_token": result["access_token"],
        "token_type": result["token_type"],
        "expires_in": result["expires_in"],
        "user": _format_auth_user(user),
    }


# PROFILE API
@router.get("/me", response_model=UserResponse)
def get_profile(
    current_user: User = Depends(get_current_user),
):
    return _format_auth_user(current_user)


# UPDATE OWN PROFILE
@router.put("/profile", response_model=UserResponse)
def update_own_profile(
    data: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if data.email and data.email.lower() != current_user.email.lower():
        dup = (
            db.query(User)
            .filter(User.email == data.email.lower(), User.id != current_user.id)
            .first()
        )
        if dup:
            raise HTTPException(status_code=400, detail="Email already in use")
        current_user.email = data.email.lower()

    if data.full_name:
        current_user.full_name = data.full_name

    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="OWN_PROFILE_UPDATED",
            target_type="USER",
            target_id=current_user.id,
            status="SUCCESS",
        )
    )
    db.commit()
    db.refresh(current_user)
    return _format_auth_user(current_user)


# LOGOUT API
@router.post("/logout")
def logout(
    current_user: User = Depends(get_current_user),
    credentials=Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    token = credentials.credentials
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    jti = payload["jti"]

    session = (
        db.query(AuthSession)
        .filter(AuthSession.token_jti == jti, AuthSession.user_id == current_user.id)
        .first()
    )

    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                actor_user_id=current_user.id,
                action="LOGOUT",
                target_type="USER",
                target_id=current_user.id,
                status="SUCCESS",
            )
        )
        db.commit()

    return {"message": "Logout successful"}


# CHANGE PASSWORD API
@router.post("/change-password")
def change_password(
    data: PasswordChangeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(data.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    if verify_password(data.new_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="New password must be different")

    current_user.password_hash = hash_password(data.new_password)

    sessions = (
        db.query(AuthSession)
        .filter(AuthSession.user_id == current_user.id, AuthSession.revoked_at.is_(None))
        .all()
    )
    now = datetime.now(timezone.utc)
    for session in sessions:
        session.revoked_at = now

    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="PASSWORD_CHANGED",
            target_type="USER",
            target_id=current_user.id,
            status="SUCCESS",
        )
    )
    db.commit()

    return {"message": "Password changed successfully. Please log in again."}
