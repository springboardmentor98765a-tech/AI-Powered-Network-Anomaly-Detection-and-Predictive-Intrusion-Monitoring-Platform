from fastapi import Depends, HTTPException, status

from app.models import User
from app.utils.dependencies import get_current_user


# Check whether the logged-in user has an allowed role
def require_roles(*allowed_roles):
    normalized_allowed = {r.upper() for r in allowed_roles}

    def role_checker(
        current_user: User = Depends(get_current_user),
    ):
        # Get roles assigned to the user from the database
        user_roles = [
            user_role.role.role_name.upper()
            for user_role in current_user.user_roles
        ]

        # Check whether at least one role is allowed
        if not any(role in normalized_allowed for role in user_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action",
            )

        return current_user

    return role_checker


# Reusable permission checks (supports both original and NetShield AI role names)
admin_only = require_roles("Administrator", "ADMIN")

analyst_only = require_roles("Security Analyst", "SECURITY ANALYST")

admin_or_analyst = require_roles(
    "Administrator",
    "ADMIN",
    "Security Analyst",
    "SECURITY ANALYST",
)

team_lead_only = require_roles("Team Lead / Supervisor", "Team Lead")

admin_or_team_lead = require_roles(
    "Administrator",
    "ADMIN",
    "Team Lead / Supervisor",
    "Team Lead",
)

any_authenticated_role = require_roles(
    "Administrator",
    "ADMIN",
    "Security Analyst",
    "SECURITY ANALYST",
    "Team Lead / Supervisor",
    "Team Lead",
    "VIEWER",
)
