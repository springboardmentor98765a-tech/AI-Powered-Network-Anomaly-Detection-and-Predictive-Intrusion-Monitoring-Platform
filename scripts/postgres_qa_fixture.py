import os
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'backend'))
from sqlalchemy import text, make_url, select
from app.config import settings
name = os.environ.get('NETSHIELD_QA_DATABASE','')
assert re.fullmatch(r'netshield_qa_[0-9a-f]{16}',name)
assert make_url(settings.database_url).database == name
from app.database import engine, Base, SessionLocal
from app.models import User, Role, ApprovalStatus, SecurityAlert, AlertSource, AlertSeverity, AlertStatus
from app.security import hash_password
PASSWORD = 'QA-only-password-2026!'
with engine.connect() as conn:
    assert conn.scalar(text('SELECT current_database()')) == name

if sys.argv[1] == 'seed':
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        for role in Role:
            db.add(User(full_name='QA '+role.value,email=role.value.lower()+'@example.com',password_hash=hash_password(PASSWORD),role=role,organization_name='QA Organization',is_active=True,is_verified=True,approval_status=ApprovalStatus.APPROVED))
        for status in [ApprovalStatus.PENDING, ApprovalStatus.REJECTED]:
            db.add(User(full_name='QA '+status.value,email=status.value.lower()+'@example.com',password_hash=hash_password(PASSWORD),role=Role.SECURITY_ANALYST,is_active=False,approval_status=status))
        for score, level, priority in [(70,'HIGH','P2'),(80,'CRITICAL','P1'),(None,None,None)]:
            db.add(SecurityAlert(source=AlertSource.HISTORICAL,source_reference='QA-FILTER-'+str(score),attack_type='QA fixture',severity=AlertSeverity.HIGH,status=AlertStatus.NEW,risk_score=score,risk_level=level,priority=priority))
        db.commit()
    print('Disposable schema and synthetic fixtures created')
elif sys.argv[1] == 'auth':
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as client:
        assert client.get('/auth/me').status_code == 401
        for role in Role:
            email=role.value.lower()+'@example.com'
            assert client.post('/auth/login',json={'email':email,'password':'wrong-password'}).status_code == 401
            r=client.post('/auth/login',json={'email':email,'password':PASSWORD})
            assert r.status_code == 200, (role,r.status_code,r.text)
            r=client.get('/auth/me')
            assert r.status_code == 200 and r.json()['role']==role.value
            r=client.get('/analytics/overview')
            assert r.status_code == (200 if role==Role.ADMINISTRATOR else 403), (role,r.status_code,r.text)
            assert client.get('/admin/accounts').status_code == (200 if role==Role.ADMINISTRATOR else 403)
            if role != Role.ADMINISTRATOR:
                for path in ['/alerts/managed','/alerts/managed/1/events','/incidents','/incidents/1','/teams','/response/tasks','/response/directory','/organizations','/organizations/memberships']:
                    assert client.get(path).status_code == 403, (role,path)
                assert client.get('/notifications').json()['records'] == []
                assert client.post('/alerts/import',json={'flow_id':1}).status_code == 403
                assert client.post('/ml/detect-and-alert',json={'source_reference':'qa-denied','features':{}}).status_code == 403
            else:
                a=client.post('/organizations',json={'name':'QA Alpha'})
                b=client.post('/organizations',json={'name':'QA Beta'})
                assert a.status_code==201 and b.status_code==201
                assert client.post('/organizations',json={'name':' qa ALPHA '}).status_code==409
                with SessionLocal() as db:
                    uid=db.scalar(select(User.id).where(User.role==Role.SECURITY_ANALYST))
                assert client.put(f'/organizations/memberships/{uid}',json={'organization_id':a.json()['id']}).status_code==200
                assert client.put(f'/organizations/memberships/{uid}',json={'organization_id':b.json()['id']}).status_code==409
            token = client.cookies.get('netshield_access')
            assert client.post('/auth/logout', headers={'Origin':'https://untrusted.example'}).status_code==403
            assert client.get('/auth/me').status_code==200
            assert client.post('/auth/logout').status_code==200
            with TestClient(app) as replay:
                assert replay.get('/auth/me',headers={'Cookie':'netshield_access='+token}).status_code==401
            assert client.get('/auth/me').status_code==401
            print('PASS',role.value)
        for status in ['pending','rejected']:
            assert client.post('/auth/login',json={'email':status+'@example.com','password':PASSWORD}).status_code==403
    print('Authentication and analytics role smoke passed')
else:
    raise SystemExit('Unknown fixture command')
