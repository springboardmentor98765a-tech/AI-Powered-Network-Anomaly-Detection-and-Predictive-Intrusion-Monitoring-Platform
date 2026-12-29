"""Synthetic detector-to-database integration; never runs on application DB."""
import os, re, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from sqlalchemy import make_url, select, text
from app.config import settings
name=os.environ.get('NETSHIELD_QA_DATABASE','')
if not re.fullmatch(r'netshield_qa_[0-9a-f]{16}',name) or make_url(settings.database_url).database != name:
    raise SystemExit('Disposable QA database required')
from app.database import engine, SessionLocal
from app.models import SecurityAlert, SecurityAlertEvent, SecurityNotification, AlertSource
from app.live_detection import Detector, Flow
from app.test_ml_alert_service import build_prediction
with engine.connect() as conn:
    assert conn.scalar(text('SELECT current_database()')) == name
p=build_prediction('SSH-Bruteforce',1.0,True,'KNOWN_ATTACK',True)
f=Flow(('192.0.2.10',45000),('192.0.2.20',22),1,1)
f.add(f.src,60,2,1); f.add(f.dst,60,18,1.1)
with patch('app.ml.prediction_engine.predict_network_flow',return_value=p):
    d=Detector(alerts=True)
    try: d.enqueue(f)
    finally: d.close()
s=d.snapshot(); assert s['errors']==0 and s['alert_events']==1,s
alert_id=s['recent'][0]['alert_id']
with SessionLocal() as db:
    a=db.get(SecurityAlert,alert_id)
    assert a is not None and a.source==AlertSource.LIVE
    assert db.scalar(select(SecurityAlertEvent.id).where(SecurityAlertEvent.alert_id==alert_id)) is not None
    assert db.scalar(select(SecurityNotification.id).where(SecurityNotification.alert_id==alert_id)) is not None
print('PASS synthetic live detector, committed alert, event and notification',alert_id)
