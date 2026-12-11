from datetime import datetime, timezone

from fastapi import HTTPException

from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import (
    User,
    Role,
    ApprovalStatus,
    SecurityTeam,
    SecurityTeamMember
)


def require_team_administrator(user: User):

    if user.role != Role.ADMINISTRATOR:

        raise HTTPException(
            status_code=403,
            detail="Administrator access is required."
        )


def visible_teams_statement(user: User):

    statement = select(SecurityTeam)

    if user.role == Role.ADMINISTRATOR:
        return statement

    statement = statement.where(
        SecurityTeam.is_active.is_(True)
    )

    if user.role == Role.ENTERPRISE:

        if not user.organization_name:

            return statement.where(False)

        return statement.where(
            SecurityTeam.organization_name
            == user.organization_name
        )

    membership = select(
        SecurityTeamMember.team_id
    ).where(
        SecurityTeamMember.user_id == user.id,
        SecurityTeamMember.is_active.is_(True)
    )

    return statement.where(
        SecurityTeam.id.in_(membership),
        SecurityTeam.organization_name
        == user.organization_name
    )


def get_team(
    db: Session,
    team_id: int,
    user: User
):

    team = db.scalar(
        visible_teams_statement(user).where(
            SecurityTeam.id == team_id
        )
    )

    if not team:

        raise HTTPException(
            status_code=404,
            detail="Team not found."
        )

    return team


def get_locked_team(
    db: Session,
    team_id: int,
    user: User
):

    require_team_administrator(user)

    team = db.scalar(
        select(SecurityTeam)
        .where(SecurityTeam.id == team_id)
        .with_for_update()
    )

    if not team:

        raise HTTPException(
            status_code=404,
            detail="Team not found."
        )

    return team


def commit_changes(db: Session):

    try:

        db.commit()

    except IntegrityError:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="The requested change conflicts with an existing record."
        )


def get_team_members(
    db: Session,
    team_id: int,
    user: User
):

    team = get_team(db, team_id, user)

    rows = db.execute(

        select(SecurityTeamMember, User)

        .join(
            User,
            User.id == SecurityTeamMember.user_id
        )

        .where(
            SecurityTeamMember.team_id == team.id,
            SecurityTeamMember.is_active.is_(True),
            User.organization_name == team.organization_name
        )

        .order_by(User.full_name)

    ).all()

    return [

        {
            "user_id": member.user_id,
            "full_name": account.full_name,
            "email": account.email,
            "role": account.role.value,
            "is_active": (
                member.is_active
                and account.is_active
                and account.approval_status
                == ApprovalStatus.APPROVED
            ),
            "joined_at": member.joined_at
        }

        for member, account in rows
    ]


def serialize_team(
    db: Session,
    team: SecurityTeam
):

    member_count = db.scalar(

        select(func.count(SecurityTeamMember.id))

        .join(
            User,
            User.id == SecurityTeamMember.user_id
        )

        .where(
            SecurityTeamMember.team_id == team.id,
            SecurityTeamMember.is_active.is_(True),
            User.is_active.is_(True),
            User.approval_status == ApprovalStatus.APPROVED,
            User.organization_name == team.organization_name
        )

    ) or 0

    leader = (
        db.get(User, team.leader_id)
        if team.leader_id
        else None
    )

    leader_valid = (
        leader
        and leader.is_active
        and leader.approval_status == ApprovalStatus.APPROVED
        and leader.organization_name == team.organization_name
    )

    return {
        "id": team.id,
        "name": team.name,
        "description": team.description,
        "organization_name": team.organization_name,
        "leader_id": team.leader_id,
        "leader_name": (
            leader.full_name
            if leader_valid
            else None
        ),
        "is_active": team.is_active,
        "member_count": member_count,
        "created_by": team.created_by,
        "created_at": team.created_at,
        "updated_at": team.updated_at
    }


def get_teams(
    db: Session,
    user: User
):

    teams = db.scalars(

        visible_teams_statement(user)

        .order_by(SecurityTeam.name)

    ).all()

    return {
        "total_records": len(teams),
        "records": [
            serialize_team(db, team)
            for team in teams
        ]
    }


def get_team_summary(
    db: Session,
    user: User
):

    teams = get_teams(db, user)["records"]

    return {
        "total_teams": len(teams),

        "active_teams": sum(
            team["is_active"]
            for team in teams
        ),

        "inactive_teams": sum(
            not team["is_active"]
            for team in teams
        ),

        "total_active_memberships": sum(
            team["member_count"]
            for team in teams
            if team["is_active"]
        )
    }


def create_team(
    db: Session,
    data,
    user: User
):

    require_team_administrator(user)

    name = data.name.strip()

    organization = data.organization_name.strip()

    if len(name) < 2 or len(organization) < 2:

        raise HTTPException(
            status_code=422,
            detail="Valid team and organization names are required."
        )

    existing_organization = db.scalar(

        select(User.id)

        .where(
            User.organization_name == organization
        )

        .limit(1)

    )

    if not existing_organization:

        raise HTTPException(
            status_code=400,
            detail="Organization does not exist."
        )

    team = SecurityTeam(
        name=name,
        description=data.description,
        organization_name=organization,
        created_by=user.id,
        is_active=True
    )

    db.add(team)

    commit_changes(db)

    db.refresh(team)

    return serialize_team(db, team)


def update_team(
    db: Session,
    team_id: int,
    data,
    user: User
):

    team = get_locked_team(db, team_id, user)

    name = data.name.strip()

    if len(name) < 2:

        raise HTTPException(
            status_code=422,
            detail="Valid team name is required."
        )

    team.name = name

    team.description = data.description

    commit_changes(db)

    db.refresh(team)

    return serialize_team(db, team)


def add_team_member(
    db: Session,
    team_id: int,
    user_id: int,
    user: User
):

    team = get_locked_team(db, team_id, user)

    if not team.is_active:

        raise HTTPException(
            status_code=409,
            detail="Cannot assign members to an inactive team."
        )

    account = db.get(User, user_id)

    if not account:

        raise HTTPException(
            status_code=404,
            detail="User not found."
        )

    if (
        not account.is_active
        or account.approval_status
        != ApprovalStatus.APPROVED
    ):

        raise HTTPException(
            status_code=400,
            detail="Only active, approved users can join a team."
        )

    if account.organization_name != team.organization_name:

        raise HTTPException(
            status_code=400,
            detail="User and team must belong to the same organization."
        )

    membership = db.scalar(

        select(SecurityTeamMember)

        .where(
            SecurityTeamMember.team_id == team_id,
            SecurityTeamMember.user_id == user_id
        )
    )

    if membership:

        if membership.is_active:

            raise HTTPException(
                status_code=409,
                detail="User is already a team member."
            )

        membership.is_active = True

        membership.removed_at = None

        membership.assigned_by = user.id

        membership.joined_at = datetime.now(timezone.utc)

    else:

        membership = SecurityTeamMember(
            team_id=team_id,
            user_id=user_id,
            assigned_by=user.id,
            is_active=True
        )

        db.add(membership)

    commit_changes(db)

    return {
        "message": "Team member assigned successfully."
    }


def remove_team_member(
    db: Session,
    team_id: int,
    user_id: int,
    user: User
):

    team = get_locked_team(db, team_id, user)

    membership = db.scalar(

        select(SecurityTeamMember)

        .where(
            SecurityTeamMember.team_id == team_id,
            SecurityTeamMember.user_id == user_id,
            SecurityTeamMember.is_active.is_(True)
        )
    )

    if not membership:

        raise HTTPException(
            status_code=404,
            detail="Active membership not found."
        )

    membership.is_active = False

    membership.removed_at = datetime.now(timezone.utc)

    if team.leader_id == user_id:

        team.leader_id = None

    commit_changes(db)

    return {
        "message": "Team member removed successfully."
    }


def assign_team_leader(
    db: Session,
    team_id: int,
    user_id: int | None,
    user: User
):

    team = get_locked_team(db, team_id, user)

    if not team.is_active:

        raise HTTPException(
            status_code=409,
            detail="Team is inactive."
        )

    if user_id is None:

        team.leader_id = None

    else:

        membership = db.scalar(

            select(SecurityTeamMember)

            .where(
                SecurityTeamMember.team_id == team_id,
                SecurityTeamMember.user_id == user_id,
                SecurityTeamMember.is_active.is_(True)
            )
        )

        account = db.get(User, user_id)

        if (
            not membership
            or not account
            or not account.is_active
            or account.approval_status != ApprovalStatus.APPROVED
            or account.organization_name != team.organization_name
        ):

            raise HTTPException(
                status_code=400,
                detail="Team leader must be an active team member."
            )

        team.leader_id = user_id

    commit_changes(db)

    db.refresh(team)

    return serialize_team(db, team)


def update_team_status(
    db: Session,
    team_id: int,
    is_active: bool,
    user: User
):

    team = get_locked_team(db, team_id, user)

    team.is_active = is_active

    commit_changes(db)

    db.refresh(team)

    return serialize_team(db, team)


def get_available_team_users(
    db: Session,
    team_id: int,
    user: User
):

    require_team_administrator(user)

    team = get_team(db, team_id, user)

    existing_members = select(
        SecurityTeamMember.user_id
    ).where(
        SecurityTeamMember.team_id == team_id,
        SecurityTeamMember.is_active.is_(True)
    )

    accounts = db.scalars(

        select(User)

        .where(
            User.organization_name == team.organization_name,
            User.is_active.is_(True),
            User.approval_status == ApprovalStatus.APPROVED,
            User.id.not_in(existing_members)
        )

        .order_by(User.full_name)

    ).all()

    return [

        {
            "id": account.id,
            "full_name": account.full_name,
            "email": account.email,
            "role": account.role.value
        }

        for account in accounts
    ]


def get_organizations(
    db: Session,
    user: User
):

    require_team_administrator(user)

    organizations = db.scalars(

        select(User.organization_name)

        .where(
            User.organization_name.is_not(None),
            User.organization_name != ""
        )

        .distinct()

        .order_by(User.organization_name)

    ).all()

    return organizations