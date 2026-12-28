import os
import sys

# Ensure backend and repository root directories are always on sys.path
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
repo_root = os.path.dirname(backend_dir)
for p in (backend_dir, repo_root):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.models.user import User
from app.models.role import Role, UserRole
from app.models.team import Team, TeamMember
from app.models.audit_log import AuditLog
from app.models.auth_session import AuthSession
