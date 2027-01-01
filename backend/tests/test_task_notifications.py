from types import SimpleNamespace
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from pydantic import ValidationError
from app.database import get_db
from app.models import Role, SecurityNotification
from app.notification_api import build_notification_router
from app.response_tasks import TaskCreate


@pytest.fixture
def client():
    engine = create_engine('sqlite://', poolclass=StaticPool, connect_args={'check_same_thread': False})
    SecurityNotification.__table__.create(engine)
    with Session(engine) as db:
        for uid, event in [(1, 'TASK_ASSIGNED'), (1, 'THREAT_ALERT'), (2, 'TASK_UPDATED')]:
            db.add(SecurityNotification(user_id=uid, event_type=event, title='Test', message='Test'))
        db.commit()
    app = FastAPI()
    app.include_router(build_notification_router(lambda: SimpleNamespace(id=1, role=Role.SECURITY_ANALYST)))
    def database():
        with Session(engine) as db:
            yield db
    app.dependency_overrides[get_db] = database
    with TestClient(app) as c:
        yield c
    engine.dispose()


def test_task_notifications_visible_only_to_recipient(client):
    result = client.get('/notifications').json()
    assert result['unread_count'] == 1
    assert [r['id'] for r in result['records']] == [1]
    assert client.patch('/notifications/2/read').status_code == 404
    assert client.patch('/notifications/3/read').status_code == 404
    assert client.patch('/notifications/1/read').status_code == 200
    assert client.get('/notifications').json()['unread_count'] == 0


def test_read_all_only_visible_notifications(client):
    assert client.patch('/notifications/read-all').json() == {'updated': 1}
    assert client.get('/notifications').json()['unread_count'] == 0
    assert client.patch('/notifications/read-all').json() == {'updated': 0}


def test_task_text_validation():
    with pytest.raises(ValidationError):
        TaskCreate(title='  x  ', description='Valid description')
    assert TaskCreate(title='  Test  ', description='  Valid description  ').title == 'Test'
