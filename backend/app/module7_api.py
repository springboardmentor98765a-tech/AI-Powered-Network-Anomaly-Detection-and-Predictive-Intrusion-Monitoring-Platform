"""Read-only benchmark inference; no automatic alert writes."""
from pathlib import Path
from functools import lru_cache
import json, math, warnings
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
def load(name):
    if name not in NAMES: raise HTTPException(404, 'Unknown dataset')
    try:
        metrics=json.loads((ROOT/f'{name}_metrics.json').read_text(encoding='utf-8'))
        samples=json.loads((ROOT/f'{name}_samples.json').read_text(encoding='utf-8'))
        with warnings.catch_warnings():
            warnings.simplefilter('error', InconsistentVersionWarning)
            model=joblib.load(ROOT/f'{name}.joblib')
        if list(model.feature_names_in_) != metrics['features'] or list(model.classes_) != metrics['classes']:
            raise ValueError('Artifact mismatch')
        return model,metrics,samples
    except Exception as exc:
        raise HTTPException(503, 'Benchmark artifacts unavailable or incompatible') from exc

def infer(name, features):
    model,m,_=load(name)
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
    frame=pd.DataFrame([row],columns=m['features']); p=model.predict_proba(frame)[0]
    ranked=sorted([{'label':str(c),'probability':float(s)} for c,s in zip(model.classes_,p)],key=lambda x:-x['probability'])
    label=ranked[0]['label']; low=label.lower(); normal=low in ('normal','benign')
    kind='benign' if normal else next((v for key,v in [('ddos','ddos'),('dos','dos'),('portscan','portscan'),('patator','brute-force'),('web attack','web attack'),('bot','bot'),('infiltration','infiltration')] if key in low),'unknown')
    keys=['Flow Duration','Total Fwd Packets','Total Backward Packets','Flow Packets/s','SYN Flag Count'] if name=='cicids2017' else ['dur','spkts','dpkts','rate','ct_dst_ltm','ct_src_dport_ltm']
    return {'classification':label,'probabilities':ranked,'risk':assess_risk(kind,ranked[0]['probability']), 'behavior':{k:features[k] for k in keys if k in features},'mode':'BENCHMARK_REVIEW_ONLY','requires_review':not normal or ranked[0]['probability']<.9}

def build_module7_router(current_user):
    router=APIRouter(prefix='/module7',tags=['Module 7'])
    @router.get('/{name}/metrics')
    def metrics(name:str,user=Depends(current_user)): return load(name)[1]
    @router.get('/{name}/samples')
    def samples(name:str,user=Depends(current_user)): return [{'index':i,'actual':s['actual']} for i,s in enumerate(load(name)[2])]
    @router.post('/{name}/sample/{index}')
    def sample(name:str,index:int,user=Depends(current_user)):
        samples=load(name)[2]
        if not 0<=index<len(samples): raise HTTPException(404,'Unknown sample')
        s=samples[index]; return {**infer(name,s['features']),'actual':s['actual'],'features':s['features']}
    @router.post('/{name}/predict')
    def predict(name:str,body:Input,user=Depends(current_user)): return infer(name,body.features)
    return router
