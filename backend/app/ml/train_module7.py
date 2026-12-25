"""Independent benchmark classifiers; does not replace existing detection models."""
from pathlib import Path
import json
import time
import numpy as np
import pandas as pd
import joblib
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, balanced_accuracy_score

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'ml_artifacts' / 'module7'
SEED = 42

def clean(frame, target):
    frame.columns = frame.columns.str.strip()
    y = frame.pop(target).astype(str).str.strip().str.replace('\ufffd', '-', regex=False).str.replace('�', '-', regex=False)
    frame = frame.drop(columns=['id', 'label', 'Label', 'Flow ID', 'Source IP', 'Destination IP', 'Timestamp'], errors='ignore')
    for col in frame:
        if col not in ('proto', 'service', 'state'):
            frame[col] = pd.to_numeric(frame[col], errors='coerce').replace([np.inf, -np.inf], np.nan).astype('float32')
        else:
            frame[col] = frame[col].fillna('unknown').astype(str)
    return frame, y

def cic():
    pools = {}
    files = sorted((ROOT/'data/cicids2017').rglob('*.csv'))
    if not files: raise RuntimeError('CICIDS2017 CSV files missing')
    for path in files:
        print('Reading', path.name, flush=True)
        for chunk in pd.read_csv(path, chunksize=40000, encoding='latin1', low_memory=False):
            chunk.columns = chunk.columns.str.strip()
            for label, group in chunk.groupby('Label'):
                group = group.sample(min(len(group), 6000), random_state=SEED)
                pool = pd.concat([pools.get(label, group.iloc[:0]), group], ignore_index=True)
                pools[label] = pool.sample(min(len(pool), 6000), random_state=SEED)
    x,y = clean(pd.concat(pools.values(), ignore_index=True), 'Label')
    keep = ~x.duplicated(); x,y=x.loc[keep],y.loc[keep]
    counts=y.value_counts(); keep=y.isin(counts[counts>=2].index); x,y=x.loc[keep],y.loc[keep]
    return train_test_split(x,y,test_size=.25,random_state=SEED,stratify=y)

def unsw():
    def load(part):
        paths=list((ROOT/'data/unsw_nb15').rglob(f'UNSW_NB15_{part}-set.csv'))
        if len(paths)!=1: raise RuntimeError(f'Expected one UNSW {part} CSV')
        frame=pd.read_csv(paths[0],low_memory=False)
        print(part, len(frame), flush=True)
        return clean(frame,'attack_cat')
    x,y=load('training'); t,z=load('testing'); t=t[x.columns]
    keep=~x.duplicated(); x,y=x.loc[keep],y.loc[keep]
    hashes=pd.util.hash_pandas_object(x,index=False)
    keep=~pd.util.hash_pandas_object(t,index=False).isin(hashes) & ~t.duplicated()
    return x,t.loc[keep],y,z.loc[keep]

def train(name, data):
    x,t,y,z=data
    cols=[c for c in x if c in ('proto','service','state')]; nums=[c for c in x if c not in cols and x[c].notna().any()]
    prep=ColumnTransformer([('num',SimpleImputer(strategy='median'),nums),('cat',OneHotEncoder(handle_unknown='ignore',sparse_output=False),cols)])
    model=Pipeline([('prep',prep),('rf',RandomForestClassifier(n_estimators=80,max_depth=22,min_samples_leaf=2,class_weight='balanced_subsample',n_jobs=4,random_state=SEED))])
    print('Training',name,len(x),'testing',len(t),flush=True); start=time.perf_counter(); model.fit(x,y); pred=model.predict(t)
    labels=sorted(set(y)|set(z)); report=classification_report(z,pred,labels=labels,output_dict=True,zero_division=0)
    benign='BENIGN' if name=='cicids2017' else 'Normal'; normal=np.asarray(z==benign); attack=~normal
    metrics={'dataset':name,'train_rows':len(x),'test_rows':len(t),'features':list(x.columns),'classes':labels,'accuracy':accuracy_score(z,pred),'balanced_accuracy':balanced_accuracy_score(z,pred),'report':report,'confusion_matrix':confusion_matrix(z,pred,labels=labels).tolist(),'false_positive_rate':float(np.mean(pred[normal]!=benign)) if normal.any() else None,'attack_detection_rate':float(np.mean(pred[attack]!=benign)) if attack.any() else None,'seconds':time.perf_counter()-start,'split':'deduplicated sampled stratified holdout' if name=='cicids2017' else 'provided partitions, exact feature overlap removed'}
    OUT.mkdir(parents=True,exist_ok=True)
    joblib.dump(model,OUT/f'{name}.joblib',compress=3)
    samples=[]
    for label in labels:
        rows=t.loc[z==label].head(3)
        for _,row in rows.iterrows():
            samples.append({'actual':label,'features':{k:(None if pd.isna(v) else v.item() if hasattr(v,'item') else v) for k,v in row.items()}})
    (OUT/f'{name}_samples.json').write_text(json.dumps(samples,allow_nan=False),encoding='utf-8')
    (OUT/f'{name}_metrics.json').write_text(json.dumps(metrics,indent=2,allow_nan=False),encoding='utf-8')
    print(name,'accuracy',metrics['accuracy'],'macro F1',report['macro avg']['f1-score'],flush=True)

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(); parser.add_argument('--dataset',choices=['both','cicids2017','unsw_nb15'],default='both'); args=parser.parse_args()
    if args.dataset in ('both','cicids2017'): train('cicids2017',cic())
    if args.dataset in ('both','unsw_nb15'): train('unsw_nb15',unsw())
