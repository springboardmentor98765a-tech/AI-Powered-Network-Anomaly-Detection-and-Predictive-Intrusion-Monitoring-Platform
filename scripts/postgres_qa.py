"""Create a disposable PostgreSQL database and run integration checks there."""
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / 'backend'
REPORT = ROOT / 'reports' / ('postgres-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
REPORT.mkdir(parents=True, exist_ok=False)
os.chdir(BACKEND)
sys.path.insert(0, str(BACKEND))
from app.config import settings
from sqlalchemy import create_engine, make_url, text

url = make_url(settings.database_url)
if url.get_backend_name() != 'postgresql':
    raise SystemExit('BLOCKED: PostgreSQL configuration required.')
name = 'netshield_qa_' + secrets.token_hex(8)
admin = create_engine(url.set(database='postgres'), isolation_level='AUTOCOMMIT')
checks = []
created = False
cleanup = 'NOT_CREATED'

def run(label, args):
    start = time.monotonic()
    try:
        with (REPORT / (label + '.log')).open('w', encoding='utf-8') as log:
            result = subprocess.run([sys.executable, *args], cwd=BACKEND, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=300)
        code = result.returncode
    except subprocess.TimeoutExpired:
        code = 124
    checks.append(dict(name=label, status='PASS' if code == 0 else 'FAIL', exit_code=code, seconds=round(time.monotonic()-start,2)))
    print(checks[-1]['status'], label, flush=True)
    return code == 0

modules = ['alert_escalation','correlation_integration','incident_risk_service','ml_alert_service','ml_detection_pipeline','risk_filters']
try:
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    created = True
    env = os.environ.copy()
    env.update(DATABASE_URL=url.set(database=name).render_as_string(hide_password=False), JWT_SECRET=secrets.token_hex(32), NETSHIELD_QA_DATABASE=name, GOOGLE_CLIENT_ID='', GOOGLE_CLIENT_SECRET='')
    env.pop('PYTHONOPTIMIZE', None)
    helper = str(ROOT / 'scripts' / 'postgres_qa_fixture.py')
    if run('isolated_schema_and_seed', [helper, 'seed']):
        for module in modules:
            run(module, ['-m', 'app.test_'+module])
        run('authenticated_role_smoke', [helper, 'auth'])
        run('live_alert_persistence', [str(ROOT / 'scripts' / 'live_alert_qa.py')])
    else:
        for module in modules + ['authenticated_role_smoke']:
            checks.append(dict(name=module,status='SKIP',reason='Fixture initialization failed'))
except Exception as exc:
    # Avoid printing connection strings or credentials.
    checks.append(dict(name='database_provisioning',status='FAIL',reason=type(exc).__name__))
    print('BLOCKED: database provisioning failed; check PostgreSQL connectivity and CREATEDB permission.')
finally:
    if created:
        try:
            with admin.connect() as conn:
                conn.execute(text(f'DROP DATABASE "{name}"'))
            cleanup = 'DROPPED'
        except Exception:
            cleanup = 'FAILED'
            checks.append(dict(name='database_cleanup',status='FAIL'))
    admin.dispose()
    for label in ['tenant_isolation','browser_workflows','live_capture','forecast_validation','performance','deployment']:
        checks.append(dict(name=label,status='SKIP',reason='Not covered by this batch'))
    summary = dict(database=name, cleanup=cleanup, counts={s:sum(c['status']==s for c in checks) for s in ['PASS','FAIL','SKIP']}, release_readiness='NOT ESTABLISHED', checks=checks)
    (REPORT/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    print(json.dumps(summary,indent=2))
    print('Report:', REPORT)
sys.exit(1 if summary['counts']['FAIL'] else 0)
