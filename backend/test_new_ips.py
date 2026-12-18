from datetime import datetime, timedelta, timezone

from app import models  # noqa: F401
from app.anomaly import db_models as a
from app.anomaly.ip_scope import classify_scope, is_trackable
from app.anomaly.new_ips import list_new_ips, sync_known_endpoints, window_ip_stats
from app.database import Base, SessionLocal, engine
from app.monitoring.db_models import CapturedPacket, CaptureSession

Base.metadata.create_all(bind=engine)

# ---- Part A: scope classification (no database) ----
cases = {
    "192.168.1.10": "private",
    "10.20.30.185": "private",
    "8.8.8.8": "public",
    "142.251.153.5": "public",
    "169.254.10.1": "link_local",
    "fe80::1": "link_local",
    "127.0.0.1": "loopback",
    "224.0.0.22": "multicast",
    "ff02::fb": "multicast",
    "0.0.0.0": "other",
    "255.255.255.255": "other",
    "not-an-ip": "other",
}
for ip, expected in cases.items():
    got = classify_scope(ip)
    assert got == expected, f"{ip}: expected {expected}, got {got}"
print("Part A passed: scope classification")
assert is_trackable("8.8.8.8") and not is_trackable("224.0.0.22")

# ---- Part B: database logic with a temporary session ----
TEST_IP = "45.79.77.201"   # an unlikely public address, used only for this test
db = SessionLocal()
session_row = None
try:
    assert db.query(a.KnownEndpoint).filter_by(ip_address=TEST_IP).first() is None, \
        "Test IP already exists; pick another TEST_IP"

    now = datetime.now(timezone.utc)
    session_row = CaptureSession(
        interface_id="test", interface_name="test", status="stopped", started_at=now
    )
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    def pkt(src, dst, size, seconds_ago):
        return CapturedPacket(
            session_id=session_row.id,
            captured_at=now - timedelta(seconds=seconds_ago),
            src_ip=src, dst_ip=dst, src_port=50000, dst_port=443,
            transport="TCP", protocol="HTTPS", basis="port_guess",
            encrypted=True, length=size, direction="outgoing",
        )

    db.add_all([
        pkt("192.168.1.50", TEST_IP, 100, 30),
        pkt("192.168.1.50", TEST_IP, 200, 20),
        pkt(TEST_IP, "192.168.1.50", 300, 10),
        pkt("192.168.1.50", "224.0.0.22", 60, 5),   # multicast must be ignored
    ])
    db.commit()

    stats = window_ip_stats(db, 1)
    assert TEST_IP in stats
    s = stats[TEST_IP]
    assert s["destination_observations"] == 2 and s["source_observations"] == 1, s
    assert s["observed_bytes"] == 600, s
    assert "224.0.0.22" not in stats
    print("Part B1 passed: window statistics", {k: s[k] for k in
          ("source_observations", "destination_observations", "observed_bytes")})

    first = list_new_ips(db, 1)
    assert any(i["ip_address"] == TEST_IP and i["scope"] == "public" for i in first["items"])
    second = list_new_ips(db, 1)
    assert second["count"] == first["count"], "list changed between two identical calls"
    print("Part B2 passed: new IP listed and stays listed on refresh (count =", first["count"], ")")

    assert sync_known_endpoints(db, window_ip_stats(db, 1)) == 0
    print("Part B3 passed: syncing again inserts nothing new")

    print("By scope:", first["by_scope"])
    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    db.query(a.KnownEndpoint).filter_by(ip_address=TEST_IP).delete()
    if session_row is not None:
        db.query(CaptureSession).filter_by(id=session_row.id).delete()  # packets cascade
    db.commit()
    db.close()