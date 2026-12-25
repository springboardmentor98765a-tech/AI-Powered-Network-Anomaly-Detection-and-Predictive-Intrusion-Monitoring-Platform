"""Read-only baseline checks. No application database connection is permitted."""
import os, sys, subprocess, json, time, shutil
from pathlib import Path
from datetime import datetime
ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/'reports'/('baseline-'+datetime.now().strftime('%Y%m%d-%H%M%S'))
REPORT.mkdir(parents=True,exist_ok=True)
env=os.environ.copy()
# Explicit settings override .env; no PostgreSQL access even for accidental DB calls.
env.update(DATABASE_URL='sqlite:///:memory:', JWT_SECRET='qa-only-not-a-production-secret', GOOGLE_CLIENT_ID='', GOOGLE_CLIENT_SECRET='', PYTHONIOENCODING='utf-8')
results=[]
def run(name,args,cwd=ROOT/'backend',timeout=600):
    start=time.monotonic()
    try:
        p=subprocess.run(args,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,encoding='utf-8',errors='replace',timeout=timeout)
        output=p.stdout; code=p.returncode
    except (OSError,subprocess.TimeoutExpired) as e:
        output=str(e); code=1
    (REPORT/(name+'.log')).write_text(output,encoding='utf-8')
    results.append(dict(name=name,status='PASS' if code==0 else 'FAIL',exit_code=code,seconds=round(time.monotonic()-start,2)))
    print(f'{results[-1]["status"]:5} {name}',flush=True)
def py(name,*args): run(name,[sys.executable,*args])
def skip(name,reason):
    results.append(dict(name=name,status='SKIP',reason=reason)); print('SKIP ',name,reason,flush=True)
py('dependency_health','-m','pip','check')
py('syntax','-m','compileall','-q','app','tests')
for name in ['risk_engine','risk_service','alert_correlation','incident_risk_engine','ml_alert_policy']:
    py(name,'-m','app.test_'+name)
py('api_and_analytics','-m','pytest','-q','tests/test_baseline.py','--junitxml='+str(REPORT/'pytest.xml'))
py('model_compatibility','-c',"import warnings; from sklearn.exceptions import InconsistentVersionWarning; warnings.simplefilter('error', InconsistentVersionWarning); from app.ml.model_loader import load_classifier,load_anomaly_detector; assert load_classifier().n_features_in_ == load_anomaly_detector().n_features_in_ == 20")
py('prediction_smoke','-m','app.ml.test_prediction_engine')
npm=shutil.which('npm.cmd') or shutil.which('npm')
if npm: run('frontend_build',[npm,'run','build'],ROOT/'frontend')
else: skip('frontend_build','npm not found')
for name in ['alert_escalation','correlation_integration','incident_risk_service','ml_alert_service','ml_detection_pipeline','risk_filters']:
    skip(name,'Requires isolated PostgreSQL test database; not executed against application records')
for name in ['authenticated_role_workflows','tenant_isolation','browser_workflows','live_capture','forecast_validation','performance','deployment']:
    skip(name,'Not covered by baseline runner')
counts={s:sum(r['status']==s for r in results) for s in ['PASS','FAIL','SKIP']}
summary=dict(counts=counts,release_readiness='NOT ESTABLISHED',checks=results)
(REPORT/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
print(counts, '\nReport:',REPORT, '\nRelease readiness: NOT ESTABLISHED')
sys.exit(1 if counts['FAIL'] else 0)
