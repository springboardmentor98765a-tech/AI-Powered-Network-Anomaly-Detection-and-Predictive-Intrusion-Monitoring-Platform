from fastapi import HTTPException

from sqlalchemy import select, func, or_, delete
from sqlalchemy.orm import Session

from .models import User, Role, ApprovalStatus, AuthSession
from .schemas import ManagedUserResponse


# ==========================================
# USER MANAGEMENT STATISTICS
# ==========================================

def get_user_summary(db: Session):

    approved_filter = (
        User.approval_status == ApprovalStatus.APPROVED
    )

    total = db.scalar(
        select(func.count(User.id))
        .where(approved_filter)
    ) or 0

    active = db.scalar(
        select(func.count(User.id))
        .where(
            approved_filter,
            User.is_active.is_(True)
        )
    ) or 0

    inactive = db.scalar(
        select(func.count(User.id))
        .where(
            approved_filter,
            User.is_active.is_(False)
        )
    ) or 0

    role_distribution = []

    for role in Role:

        count = db.scalar(
            select(func.count(User.id))
            .where(
                approved_filter,
                User.role == role
            )
        ) or 0

        role_distribution.append({
            "role": role.value,
            "count": count
        })

    return {
        "total_users": total,
        "active_users": active,
        "inactive_users": inactive,
        "role_distribution": role_distribution
    }


# ==========================================
# USER DIRECTORY
# ==========================================

def get_managed_users(
    db: Session,
    search: str | None = None,
    role: Role | None = None,
    is_active: bool | None = None,
    page: int = 1,
    page_size: int = 10
):

    filters = [
        User.approval_status == ApprovalStatus.APPROVED
    ]

    if role is not None:
        filters.append(User.role == role)

    if is_active is not None:
        filters.append(User.is_active == is_active)

    if search and search.strip():

        search_value = f"%{search.strip()}%"

        filters.append(
            or_(
                User.full_name.ilike(search_value),
                User.email.ilike(search_value),
                User.organization_name.ilike(search_value)
            )
        )

    total = db.scalar(
        select(func.count(User.id))
        .where(*filters)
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
            ManagedUserResponse.model_validate(user)
            for user in users
        ]
    }


# ==========================================
# INDIVIDUAL USER DETAILS
# ==========================================

def get_managed_user(
    db: Session,
    user_id: int
):

    user = db.get(User, user_id)

    if (
        not user
        or user.approval_status != ApprovalStatus.APPROVED
    ):

        raise HTTPException(
            status_code=404,
            detail="Approved user not found."
        )

    return user


# ==========================================
# VALIDATE USER MANAGEMENT ACTION
# ==========================================

def validate_management_action(
    db: Session,
    user_id: int,
    administrator_id: int
):

    if user_id == administrator_id:

        raise HTTPException(
            status_code=400,
            detail="You cannot modify your own account."
        )

    user = db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
    )

    if not user:

        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    if user.approval_status != ApprovalStatus.APPROVED:

        raise HTTPException(
            status_code=409,
            detail="Only approved accounts can be managed."
        )

    if user.role == Role.ADMINISTRATOR:

        raise HTTPException(
            status_code=403,
            detail="Administrator accounts are protected."
        )

    return user


# ==========================================
# UPDATE USER ROLE
# ==========================================

def update_user_role(
    db: Session,
    user_id: int,
    new_role: Role,
    administrator_id: int
):

    user = validate_management_action(
        db,
        user_id,
        administrator_id
    )

    if new_role == Role.ADMINISTRATOR:

        raise HTTPException(
            status_code=403,
            detail="Administrator roles require an authorized setup process."
        )

    if (
        new_role == Role.ENTERPRISE
        and not (user.organization_name or "").strip()
    ):

        raise HTTPException(
            status_code=400,
            detail="Organization name is required for Enterprise users."
        )

    if user.role != new_role:
        db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    user.role = new_role

    db.commit()
    db.refresh(user)

    return user


# ==========================================
# ACTIVATE OR DEACTIVATE USER
# ==========================================

def update_user_status(
    db: Session,
    user_id: int,
    is_active: bool,
    administrator_id: int
):

    user = validate_management_action(
        db,
        user_id,
        administrator_id
    )

    if not is_active:
        db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    user.is_active = is_active

    db.commit()
    db.refresh(user)

    return user