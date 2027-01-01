import pandas as pd
import pytest
from app import monitoring

@pytest.fixture
def dataset(tmp_path, monkeypatch):
    path = tmp_path / 'traffic.parquet'
    pd.DataFrame({
        'Flow ID': [1, 2, 3, 4],
        'Timestamp': pd.to_datetime(['2018-01-01 01:00', '2018-01-01 01:01', '2018-01-01 02:00', '2018-01-01 02:01']),
        'Timestamp Raw': ['a', 'b', 'c', 'd'],
        'Protocol': ['6', '6', '17', '6'],
        'Flow Duration': [1, 2, 3, 4],
        'Label': ['Benign', 'SSH', 'Benign', 'SSH'],
        'Traffic Type': ['Normal', 'Attack', 'Normal', 'Attack'],
    }).to_parquet(path, row_group_size=2)
    monkeypatch.setattr(monitoring, 'DATASET_PATH', path)
    monkeypatch.setattr(monitoring, 'SNAPSHOT', tmp_path / 'snapshot.json')
    funcs = [monitoring.get_monitoring_summary, monitoring.get_monitoring_flows, monitoring.get_monitoring_timeline]
    for f in funcs: f.cache_clear()
    yield
    for f in funcs: f.cache_clear()

def test_summary_and_timeline(dataset):
    summary = monitoring.get_monitoring_summary()
    assert summary['total_flows'] == 4
    assert summary['attack_flows'] == 2
    assert sum(r['attack'] for r in monitoring.get_monitoring_timeline('hour')['data']) == 2
    assert len(monitoring.get_monitoring_timeline('day')['data']) == 1

def test_filtered_pagination_and_export(dataset):
    page = monitoring.get_monitoring_flows(2, 1, traffic_type='attack')
    assert page['total_records'] == 2
    assert page['records'][0]['flow_id'] == 4
    assert monitoring.get_monitoring_flows(3, 1, traffic_type='attack')['records'] == []
    csv = ''.join(monitoring.generate_monitoring_csv(traffic_type='attack'))
    assert len(csv.splitlines()) == 3

def test_snapshot_roundtrip(dataset):
    expected = monitoring.get_monitoring_summary()
    monitoring.build_snapshot()
    monitoring.get_monitoring_summary.cache_clear()
    assert monitoring.get_monitoring_summary() == expected
