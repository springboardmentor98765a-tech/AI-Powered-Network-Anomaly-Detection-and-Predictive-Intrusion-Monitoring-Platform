from datetime import datetime, timedelta, timezone

from app import models  # noqa: F401
from app.anomaly.db_models import FlowDailyStat
from app.anomaly.errors import AnomalyError
from app.anomaly.patterns import _endpoint_rows, _flow_rows, harvest_daily_stats, pattern_analysis
from app.database import Base, SessionLocal, engine
from app.monitoring.db_models import CapturedPacket, CaptureSession

Base.metadata.create_all(bind=engine)   # creates flow_daily_stats

SRC, DST = "198.51.100.21", "198.51.100.22"   # reserved documentation addresses
db = SessionLocal()
session_row = None
try:
    assert db.query(FlowDailyStat).filter(FlowDailyStat.src_ip == SRC).first() is None, "Test IP already used"

    now = datetime.now(timezone.utc)
    today = now.date()
    session_row = CaptureSession(interface_id="test", interface_name="test", status="stopped", started_at=now)
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    def pkt(proto, dport, size, seconds_ago):
        return CapturedPacket(
            session_id=session_row.id, captured_at=now - timedelta(seconds=seconds_ago),
            src_ip=SRC, dst_ip=DST, src_port=50000, dst_port=dport,
            transport="TCP" if proto == "HTTPS" else "UDP", protocol=proto,
            basis="port_guess", encrypted=proto == "HTTPS", length=size, direction="outgoing",
        )

    db.add_all([pkt("HTTPS", 443, 100, 30), pkt("HTTPS", 443, 100, 20),
                pkt("HTTPS", 443, 100, 10), pkt("DNS", 53, 80, 5)])
    db.commit()

    # ---- harvest ----
    harvest_daily_stats(db)
    https = db.query(FlowDailyStat).filter_by(src_ip=SRC, protocol="HTTPS").one()
    assert https.packets == 3 and https.bytes == 300 and https.dst_port == 443
    print("Harvest OK: HTTPS flow stored with 3 packets, 300 bytes")

    harvest_daily_stats(db)
    db.refresh(https)
    assert https.packets == 3, "running the harvest twice must not double-count"
    print("Idempotent OK: second harvest did not change the count")

    # simulate the 24-hour purge deleting one packet, then harvest again
    victim = db.query(CapturedPacket).filter_by(session_id=session_row.id, protocol="HTTPS").first()
    db.delete(victim)
    db.commit()
    harvest_daily_stats(db)
    db.refresh(https)
    assert https.packets == 3, "a purged packet must not shrink the stored count"
    print("Purge-safe OK: count stayed 3 after a packet was deleted")

    # ---- two earlier days from two other sessions for the HTTPS flow ----
    for offset, fake_session in ((1, 900001), (2, 900002)):
        db.add(FlowDailyStat(
            day=today - timedelta(days=offset), session_id=fake_session,
            src_ip=SRC, dst_ip=DST, transport="TCP", protocol="HTTPS", dst_port=443,
            packets=10, bytes=1000, last_seen_at=now - timedelta(days=offset),
        ))
    db.commit()

    flows = {(f["protocol"], f["destination_port"]): f for f in _flow_rows(db, 30) if f["source_ip"] == SRC}
    https_flow, dns_flow = flows[("HTTPS", 443)], flows[("DNS", 53)]
    assert https_flow["packets"] == 23 and https_flow["active_days"] == 3
    assert https_flow["capture_sessions"] == 3 and https_flow["recurring"] is True
    assert dns_flow["recurring"] is False, "one day, one session = provisional"
    print("Flows OK: HTTPS recurring (3 days, 3 sessions), DNS provisional")

    ep = {e["ip_address"]: e for e in _endpoint_rows(db, 30)}
    assert ep[SRC]["source_packets"] == 24 and ep[SRC]["destination_packets"] == 0, ep[SRC]
    assert ep[SRC]["active_days"] == 3 and ep[SRC]["recurring"] is True
    assert ep[DST]["destination_packets"] == 24
    print("Endpoints OK:", SRC, "observations =", ep[SRC]["observations"])

    # lookback window of 7 days still sees all three days
    full = pattern_analysis(db, days=7, harvest=False)
    print("Summary (7 days):", full["summary"])

    for bad in (dict(days=5), dict(limit="x")):
        try:
            pattern_analysis(db, harvest=False, **bad)
            raise SystemExit(f"should have failed: {bad}")
        except AnomalyError as err:
            print("Rejected", bad, "->", err.code)

    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    db.query(FlowDailyStat).filter(FlowDailyStat.src_ip == SRC).delete()
    if session_row is not None:
        db.query(CaptureSession).filter_by(id=session_row.id).delete()   # packets cascade
    db.commit()
    db.close()