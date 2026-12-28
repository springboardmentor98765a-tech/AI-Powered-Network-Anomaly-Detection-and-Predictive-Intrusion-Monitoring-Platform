from app.live_capture import FlowMeter

def test_bidirectional_and_bounds():
    m = FlowMeter(limit=1)
    a, b = ('a', 1), ('b', 2)
    m.add(a,b,'TCP',100,1)
    m.add(b,a,'TCP',50,1)
    assert m.snapshot()['tracked_flows'] == 1
    assert m.snapshot()['timeline'] == [[1,2,150]]
    m.add(a,b,'UDP',20,2)
    assert m.snapshot()['evicted_flows'] == 1
    assert m.snapshot()['bytes'] == 170
    assert m.snapshot()['protocols'] == {'TCP':2,'UDP':1}
    for t in range(3,200):
        m.add(a,b,'UDP',1,t)
    assert len(m.snapshot()['timeline']) == 120
