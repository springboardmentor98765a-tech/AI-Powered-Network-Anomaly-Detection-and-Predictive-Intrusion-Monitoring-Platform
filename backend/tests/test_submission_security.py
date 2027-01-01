from types import SimpleNamespace
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app.main import app, current_user
from app.models import Role
from app.schemas import RegisterRequest
from app import user_management

@pytest.mark.parametrize("role", [Role.SECURITY_ANALYST, Role.SOC_TEAM, Role.ENTERPRISE])
def test_shared_operations_admin_only(role):
    app.dependency_overrides[current_user] = lambda: SimpleNamespace(role=role)
    try:
        with __import__("contextlib").closing(TestClient(app)) as client:
            for path in ("/alerts/managed", "/alerts/managed/1", "/incidents", "/incidents/1", "/organizations"):
                assert client.get(path).status_code == 403, path
    finally:
        app.dependency_overrides.clear()


def test_registration_rejects_blank_name():
    with pytest.raises(ValidationError):
        RegisterRequest(full_name="   ", email="person@example.com", password="example-password")


def test_registration_normalizes_organization():
    data = RegisterRequest(full_name="  Example User  ", email="person@example.com", password="example-password", organization_name="   ")
    assert data.full_name == "Example User"
    assert data.organization_name == ""


@pytest.mark.parametrize("action", ["deactivate", "change_role"])
def test_management_revokes_sessions(monkeypatch, action):
    from unittest.mock import Mock
    db = Mock()
    user = SimpleNamespace(id=7, role=Role.SECURITY_ANALYST, is_active=True)
    monkeypatch.setattr(user_management, "validate_management_action", lambda *args: user)
    if action == "deactivate":
        user_management.update_user_status(db, 7, False, 1)
    else:
        user_management.update_user_role(db, 7, Role.SOC_TEAM, 1)
    statement = db.execute.call_args.args[0]
    assert statement.table.name == "auth_sessions"
    assert 7 in statement.compile().params.values()
    db.commit.assert_called_once()
