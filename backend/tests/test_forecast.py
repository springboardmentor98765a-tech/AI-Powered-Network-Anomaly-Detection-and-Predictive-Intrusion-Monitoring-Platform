from app.ml.intrusion_forecast import generate_intrusion_forecast
from datetime import datetime,timedelta

def rows(n):
    return [dict(timestamp=(datetime(2018,2,14,9)+timedelta(minutes=i)).strftime('%d/%m/%Y %H:%M:%S'),risk_score=i,actual_label='Benign' if i<8 else 'Attack') for i in range(n)]

def test_order_and_validation():
    r=generate_intrusion_forecast(rows(20)[::-1]); assert r['status']=='COMPLETED'; assert r['validation']['test_minutes']==6; assert r['validation']['trend_mae']==0; assert r['validation']['persistence_mae']==1; assert len(r['forecast'])==5

def test_missing_and_gap():
    assert generate_intrusion_forecast(rows(9))['status']=='INSUFFICIENT_DATA'
    assert generate_intrusion_forecast(rows(20)[0:8]+rows(20)[12:])['status']=='INSUFFICIENT_DATA'


def test_missing_labels_are_not_counted_as_attacks():
    data = rows(10)
    data[4]['actual_label'] = None
    assert generate_intrusion_forecast(data)['status'] == 'INSUFFICIENT_DATA'

def test_mixed_timezone_inputs_are_normalized():
    data = rows(10)
    data[4]['timestamp'] = '14/02/2018 09:04:00+00:00'
    assert generate_intrusion_forecast(data)['status'] == 'COMPLETED'
