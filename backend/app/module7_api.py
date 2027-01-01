"""Benchmark inference with explicit administrator-reviewed historical alert submission."""
from pathlib import Path
from functools import lru_cache
import json, math, warnings, hashlib
from datetime import datetime, timezone, timedelta
from sqlalchemy import select, text
from .database import get_db
from .models import Role, SecurityAlert, AlertSource, AlertStatus, AlertSeverity, AlertHistory
from .alert_event_service import record_alert_event
from .notification_service import notify_alert
import joblib
import pandas as pd
from sklearn.exceptions import InconsistentVersionWarning
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .risk_engine import assess_risk

ROOT = Path(__file__).resolve().parents[1] / 'ml_artifacts/module7'
NAMES = ('cicids2017', 'unsw_nb15')
CATS = {'proto','service','state'}
class Input(BaseModel):
    features: dict[str, float | str | None]

@lru_cache(maxsize=2)
def metadata(name):
    if name not in NAMES: raise HTTPException(404, 'Unknown dataset')
    try:
        metrics=json.loads((ROOT/f'{name}_metrics.json').read_text(encoding='utf-8'))
        samples=json.loads((ROOT/f'{name}_samples.json').read_text(encoding='utf-8'))
        return metrics,samples
    except Exception as exc:
        raise HTTPException(503, 'Benchmark metadata unavailable') from exc

from threading import RLock
_model_lock = RLock()

@lru_cache(maxsize=1)
def load_model(name):
    metrics,_=metadata(name)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', InconsistentVersionWarning)
            model=joblib.load(ROOT/f'{name}.joblib')
        if list(model.feature_names_in_) != metrics['features'] or list(model.classes_) != metrics['classes']:
            raise ValueError('Artifact mismatch')
        params={k:1 for k in model.get_params(deep=True) if k.split('__')[-1]=='n_jobs'}
        if params: model.set_params(**params)
        return model
    except Exception as exc:
        raise HTTPException(503, 'Benchmark artifacts unavailable or incompatible') from exc

_active_model = None

def predict_probabilities(name, frame):
    global _active_model
    with _model_lock:
        if _active_model != name:
            load_model.cache_clear()
            _active_model = None
        model=load_model(name)
        _active_model=name
        return model.predict_proba(frame)[0], list(model.classes_)

def infer(name, features):
    m,_=metadata(name)
    if set(features)!=set(m['features']): raise HTTPException(422,'Exact dataset feature names required')
    row={}
    for k,v in features.items():
        if k in CATS:
            if not isinstance(v,str) or not v.strip() or len(v)>100: raise HTTPException(422,f'Invalid {k}')
            row[k]=v
        else:
            if v is None: row[k]=float('nan'); continue
            if not isinstance(v,(float,int)) or not math.isfinite(v) or abs(v)>3.4e38: raise HTTPException(422,f'Invalid {k}')
            row[k]=v
    if all(pd.isna(v) for k,v in row.items() if k not in CATS): raise HTTPException(422,'Numeric evidence required')
    frame=pd.DataFrame([row],columns=m['features']); p,classes=predict_probabilities(name,frame)
    ranked=sorted([{'label':str(c),'probability':float(s)} for c,s in zip(classes,p)],key=lambda x:-x['probability'])
    label=ranked[0]['label']; low=label.lower(); normal=low in ('normal','benign')
    kind='benign' if normal else next((v for key,v in [('ddos','ddos'),('dos','dos'),('portscan','portscan'),('patator','brute-force'),('web attack','web attack'),('bot','bot'),('infiltration','infiltration')] if key in low),'unknown')
    keys=['Flow Duration','Total Fwd Packets','Total Backward Packets','Flow Packets/s','SYN Flag Count'] if name=='cicids2017' else ['dur','spkts','dpkts','rate','ct_dst_ltm','ct_src_dport_ltm']
    return {'classification':label,'probabilities':ranked,'risk':assess_risk(kind,ranked[0]['probability']), 'behavior':{k:features[k] for k in keys if k in features},'mode':'BENCHMARK_REVIEW_ONLY','requires_review':not normal or ranked[0]['probability']<.9}

def build_module7_router(current_user):
    router=APIRouter(prefix='/module7',tags=['Module 7'])
    @router.get('/{name}/metrics')
    def metrics(name:str,user=Depends(current_user)): return metadata(name)[0]
    @router.get('/{name}/samples')
    def samples(name:str,user=Depends(current_user)): return [{'index':i,'actual':s['actual']} for i,s in enumerate(metadata(name)[1])]
    @router.post('/{name}/sample/{index}')
    def sample(name:str,index:int,user=Depends(current_user)):
        samples=metadata(name)[1]
        if not 0<=index<len(samples): raise HTTPException(404,'Unknown sample')
        s=samples[index]; return {**infer(name,s['features']),'actual':s['actual'],'features':s['features']}
    @router.post('/{name}/predict')
    def predict(name:str,body:Input,user=Depends(current_user)): return infer(name,body.features)
    @router.post('/{name}/sample/{index}/review-alert')
    def review_alert(name:str,index:int,user=Depends(current_user),db=Depends(get_db)):
        if user.role != Role.ADMINISTRATOR:
            raise HTTPException(403, 'Administrator access required')
        metrics, samples = metadata(name)
        if not 0 <= index < len(samples): raise HTTPException(404, 'Unknown sample')
        s = samples[index]
        result = infer(name, s['features'])
        if result['classification'].lower() in ('normal','benign'):
            raise HTTPException(422, 'Normal predictions cannot enter the benchmark alert queue')
        risk = result['risk']
        digest = hashlib.sha256(json.dumps(s['features'],sort_keys=True,allow_nan=False).encode()).hexdigest()
        ref = f'MODULE7-BENCHMARK:{name}:{digest}'
        if db.get_bind().dialect.name == 'postgresql':
            db.execute(text('SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))'), {'key':ref})
        existing = db.scalar(select(SecurityAlert).where(SecurityAlert.source==AlertSource.HISTORICAL, SecurityAlert.source_reference==ref))
        if existing: return {'alert_id':existing.id,'duplicate':True}
        now = datetime.now(timezone.utc)
        alert = SecurityAlert(source=AlertSource.HISTORICAL, source_reference=ref,
            attack_type=result['classification'], severity=AlertSeverity(risk['risk_level']), status=AlertStatus.NEW,
            confidence_score=result['probabilities'][0]['probability'], is_anomaly=None,
            occurrence_count=1, asset_criticality='UNKNOWN', created_at=now, updated_at=now,
            last_seen_at=now, risk_score=risk['risk_score'], risk_level=risk['risk_level'],
            priority=risk['priority'], risk_policy_version=risk['policy_version'],
            response_due_at=now+timedelta(minutes=risk['response_minutes']),
            risk_factors={**risk['risk_factors'],'benchmark_dataset':name,'anomaly_evidence_available':False,'reviewed_by':user.id},
            description=f'HISTORICAL BENCHMARK ONLY — {name}, sample {index+1}. Actual label: {s["actual"]}. Administrator submitted for review; not a live threat.')
        db.add(alert); db.flush()
        record_alert_event(db,alert,ref,'CREATED',alert.confidence_score,None)
        db.add(AlertHistory(alert_id=alert.id,action='BENCHMARK_REVIEW',new_status='NEW',performed_by=user.id,notes='Explicit historical benchmark submission'))
        notify_alert(db,alert)
        db.commit()
        return {'alert_id':alert.id,'duplicate':False}
    return router
