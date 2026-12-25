from datetime import datetime, timezone, timedelta
from types import SimpleNamespace as Row
import pytest
from fastapi.testclient import TestClient
from app.main import app, current_user
from app.models import Role
from app.security_analytics import build_summary

@pytest.fixture
def client():
    # No lifespan: do not run application schema creation.
    c = TestClient(app)
    yield c
    app.dependency_overrides.clear()
    c.close()

def test_health(client):
    assert client.get('/health').json() == {'status':'ok'}

def test_openapi(client):
    paths = client.get('/openapi.json').json()['paths']
    assert {'/auth/login','/monitoring/summary','/analytics/overview','/ml/detect-and-alert'} <= paths.keys()

@pytest.mark.parametrize('path',['/auth/me','/monitoring/summary','/analytics/overview','/notifications'])
def test_anonymous_denied(client,path):
    assert client.get(path).status_code == 401

@pytest.mark.parametrize('role',[Role.SECURITY_ANALYST,Role.SOC_TEAM,Role.ENTERPRISE])
def test_analytics_non_admin_denied(client,role):
    app.dependency_overrides[current_user] = lambda: Row(role=role)
    assert client.get('/analytics/overview').status_code == 403

def test_analytics_empty():
    now=datetime.now(timezone.utc)
    result=build_summary([],[],[],now,7)
    assert result['metrics']['alerts']==0
    assert result['metrics']['average_risk'] is None
    assert result['metrics']['incident_resolution_rate'] is None
    assert len(result['timeline'])==7
    assert result['peak_day'] is None

def test_analytics_counts():
    now=datetime.now(timezone.utc)
    alert=Row(created_at=now,risk_score=80,status='NEW',priority='P1',attack_type='SSH-Bruteforce',risk_level='CRITICAL',response_due_at=now-timedelta(minutes=1),destination_port=22,source_ip='192.0.2.1',protocol='TCP')
    incident=Row(created_at=now-timedelta(minutes=10),resolved_at=now,status='RESOLVED')
    r=build_summary([alert],[incident],[Row(status='CLOSED')],now,7)
    assert r['metrics']['critical_alerts']==1
    assert r['metrics']['overdue_alerts']==1
    assert r['metrics']['incident_resolution_rate']==100
    assert r['metrics']['mean_resolution_minutes']==10
    assert r['metrics']['closed_tasks']==1
    assert sum(x['count'] for x in r['timeline'])==1
    assert sum(x['CRITICAL'] for x in r['risk_timeline'])==1
    assert r['targeted_ports']==[{'name':'22','count':1}]
