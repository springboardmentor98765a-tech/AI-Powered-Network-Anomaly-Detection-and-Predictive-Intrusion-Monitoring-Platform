from datetime import datetime, timedelta, timezone

from app import models  # noqa: F401
from app.anomaly.behavior import behavior_analysis
from app.anomaly.errors import AnomalyError
from app.database import Base, SessionLocal, engine
from app.monitoring.db_models import CapturedPacket, CaptureSession

Base.metadata.create_all(bind=engine)

SRC, DST = "198.51.100.7", "198.51.100.8"   # reserved documentation addresses
db = SessionLocal()
session_row = None
try:
    assert db.query(CapturedPacket).filter(CapturedPacket.src_ip == SRC).first() is None, \
        "Test IP already used"

    now = datetime.now(timezone.utc)
    session_row = CaptureSession(
        interface_id="test", interface_name="test", status="stopped", started_at=now
    )
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    def pkt(src, dst, sport, dport, proto, size, seconds_ago):
        return CapturedPacket(
            session_id=session_row.id, captured_at=now - timedelta(seconds=seconds_ago),
            src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
            transport="TCP" if proto != "DNS" else "UDP", protocol=proto,
            basis="port_guess", encrypted=proto == "HTTPS", length=size, direction="outgoing",
        )

    db.add_all([
        # Flow 1: 3 packets, 600 bytes, spans 20 seconds
        pkt(SRC, DST, 50000, 443, "HTTPS", 100, 30),
        pkt(SRC, DST, 50000, 443, "HTTPS", 200, 20),
        pkt(SRC, DST, 50000, 443, "HTTPS", 300, 10),
        # Flow 2: a different source port is a different flow
        pkt(SRC, DST, 50001, 443, "HTTPS", 50, 5),
        # Flow 3: a different protocol and destination port
        pkt(SRC, DST, 53000, 53, "DNS", 80, 4),
    ])
    db.commit()

    result = behavior_analysis(db, hours=1, ip=SRC)
    s = result["summary"]
    assert s["packets_analyzed"] == 5, s
    assert s["traffic_bytes"] == 730, s
    assert s["flows"] == 3, s
    assert s["unique_source_ips"] == 1 and s["unique_destination_ips"] == 1, s
    print("Summary OK:", s)

    top = result["items"][0]                       # sorted by bytes, flow 1 is the largest
    assert (top["source_port"], top["packets"], top["bytes"]) == (50000, 3, 600), top
    assert top["avg_packet_size"] == 200.0, top
    assert top["duration_seconds"] == 20.0, top
    assert top["avg_packets_per_second"] == 0.15, top
    print("Top flow OK:", top["source_ip"], "->", top["destination_ip"],
          top["protocol"], top["packets"], "packets", top["bytes"], "bytes")

    only_dns = behavior_analysis(db, hours=1, ip=SRC, protocol="DNS")
    assert only_dns["summary"]["flows"] == 1 and only_dns["items"][0]["destination_port"] == 53
    print("Protocol filter OK")

    by_packets = behavior_analysis(db, hours=1, ip=SRC, sort="packets", limit=1)
    assert by_packets["returned"] == 1 and by_packets["truncated"] is True
    print("Limit and truncated flag OK")

    for bad in (
        dict(hours=5), dict(sort="evil; DROP TABLE users"), dict(ip="not-an-ip"), dict(limit="x"),
    ):
        try:
            behavior_analysis(db, **bad)
            raise SystemExit(f"should have failed: {bad}")
        except AnomalyError as err:
            print("Rejected", bad, "->", err.code)

    overall = behavior_analysis(db, hours=1)
    print("Whole last hour (your real traffic + test rows):", overall["summary"])
    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    if session_row is not None:
        db.query(CaptureSession).filter_by(id=session_row.id).delete()  # packets cascade
    db.commit()
    db.close()