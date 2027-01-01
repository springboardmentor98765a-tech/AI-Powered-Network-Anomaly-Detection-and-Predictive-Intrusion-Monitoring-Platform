from app.live_detection import Tracker, eligible
from app.ml.features import FEATURE_COLUMNS
import pytest

def test_features():
    out=[]; t=Tracker(out.append); a=('a',1234); b=('b',22)
    t.add(a,b,0,2,1); t.add(b,a,0,18,1.001); t.add(a,b,20,16,1.002); t.add(b,a,10,20,1.003)
    assert len(out)==1
    f=out[0].features()
    assert list(f)==FEATURE_COLUMNS
    assert f['Flow Duration']==pytest.approx(3000)
    assert f['Flow IAT Mean']==pytest.approx(1000)
    assert f['TotLen Fwd Pkts']==20 and f['TotLen Bwd Pkts']==10
    assert f['Fwd Pkt Len Std']==pytest.approx(14.1421356)
    assert f['SYN Flag Cnt']==2 and f['RST Flag Cnt']==1 and f['ACK Flag Cnt']==3

def test_bounds_and_expiry():
    out=[]; t=Tracker(out.append,1); a=('a',1); b=('b',22)
    t.add(a,b,1,16,1); assert not t.flows
    t.add(a,b,0,2,1); t.add(('c',2),b,0,2,2); assert t.skipped==1
    t.add(b,('c',2),0,18,3); t.expire(19); assert len(out)==1 and not t.flows

def test_alert_gate():
    p={'random_forest':{'predicted_class':'SSH-Bruteforce','confidence':.96},'isolation_forest':{'is_anomaly':True}}
    assert eligible(p,22) and not eligible(p,443)
    p['isolation_forest']['is_anomaly']=False
    assert not eligible(p,22)


def test_expired_tuple_reuse():
    out=[]; t=Tracker(out.append); a=('a',1234); b=('b',22)
    t.add(a,b,0,2,1); t.add(b,a,0,18,2)
    t.add(a,b,0,2,20)
    assert len(out)==1
    assert out[0].features()['Tot Fwd Pkts']==1
    assert next(iter(t.flows.values())).first==20


def test_expired_tuple_non_syn_not_reused():
    out=[]; t=Tracker(out.append); a=('a',1234); b=('b',22)
    t.add(a,b,0,2,1); t.add(b,a,0,18,2)
    t.add(a,b,10,16,20)
    assert len(out)==1 and not t.flows
