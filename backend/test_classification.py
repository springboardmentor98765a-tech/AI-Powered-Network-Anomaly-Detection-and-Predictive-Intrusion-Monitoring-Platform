from datetime import datetime, timedelta, timezone

from app import models  # noqa: F401
from app.anomaly.classification import classify_findings, score_to_level
from app.anomaly.db_models import AccessDenial, KnownEndpoint
from app.anomaly.errors import AnomalyError
from app.database import Base, SessionLocal, engine
from app.monitoring.db_models import CapturedPacket, CaptureSession

Base.metadata.create_all(bind=engine)

# ---- Part A: score bands ----
expected = {0: "informational", 9: "informational", 10: "low", 29: "low", 30: "medium",
            49: "medium", 50: "high", 79: "high", 80: "critical", 100: "critical"}
for score, level in expected.items():
    assert score_to_level(score) == level, (score, level)
print("Part A passed: score bands")

# ---- Part B: detectors with temporary data ----
SWEEP_SRC, SWEEP_DST = "198.51.100.31", "198.51.100.32"
FAN_SRC = "198.51.100.41"
db = SessionLocal()
session_row = None
try:
    assert db.query(KnownEndpoint).filter_by(ip_address=SWEEP_SRC).first() is None, "Test IP already used"

    now = datetime.now(timezone.utc)
    # Start inside a finished 10-minute bucket so all test packets share one bucket.
    base_ts = (int(now.timestamp()) // 600) * 600 - 600 + 30
    base = datetime.fromtimestamp(base_ts, tz=timezone.utc)

    session_row = CaptureSession(interface_id="test", interface_name="test", status="stopped", started_at=now)
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    def pkt(src, dst, dport, seconds):
        return CapturedPacket(
            session_id=session_row.id, captured_at=base + timedelta(seconds=seconds),
            src_ip=src, dst_ip=dst, src_port=50000, dst_port=dport,
            transport="TCP", protocol="OTHER", basis="port_guess", encrypted=False,
            length=60, direction="outgoing",
        )

    packets = []
    for k in range(36):                                   # 18 ports x 2 packets over 70 seconds
        packets.append(pkt(SWEEP_SRC, SWEEP_DST, 1000 + k // 2, k * 2))
    for i in range(45):                                   # 45 different hosts, 1 packet each
        packets.append(pkt(FAN_SRC, f"203.0.113.{i + 1}", 443, i))
    db.add_all(packets)

    for _ in range(3):
        db.add(AccessDenial(user_id=None, user_role="team_lead", client_ip="10.9.9.9",
                            endpoint="/test/protected-xyz", method="GET", required_roles="administrator"))
    db.add(AccessDenial(user_id=None, user_role="security_analyst", client_ip="10.9.9.8",
                        endpoint="/test/single", method="GET", required_roles="administrator"))
    db.commit()

    result = classify_findings(db, hours=1, limit=500)
    found = {f["id"].split(":")[0] + ":" + (f["source_ip"] or ""): f for f in result["findings"]}

    sweep = next(f for f in result["findings"] if f["category"] == "port_sweep" and f["source_ip"] == SWEEP_SRC)
    assert sweep["evidence"]["unique_destination_ports"] == 18, sweep["evidence"]
    assert sweep["risk_score"] == 66 and sweep["risk_level"] == "high", sweep["risk_score"]
    assert sweep["assessment"] == "potentially_dangerous"
    print("Port sweep OK:", sweep["risk_score"], sweep["risk_level"], "-", sweep["assessment_label"])
    print("   factors:", [(f["factor"], f["points"]) for f in sweep["score_factors"]])

    fan = next(f for f in result["findings"] if f["category"] == "host_fanout" and f["source_ip"] == FAN_SRC)
    assert fan["evidence"]["unique_destination_ips"] == 45, fan["evidence"]
    assert fan["risk_score"] == 62 and fan["risk_level"] == "high", fan["risk_score"]
    print("Fan-out OK:", fan["risk_score"], fan["risk_level"])
    print("   factors:", [(f["factor"], f["points"]) for f in fan["score_factors"]])

    new_ip = next(f for f in result["findings"] if f["id"] == f"new_ip:{SWEEP_SRC}")
    assert new_ip["risk_score"] <= 29 and new_ip["category"] == "new_ip"
    print("New IP OK: score", new_ip["risk_score"], "(capped below Medium)")

    repeated = next(f for f in result["findings"] if f["evidence"].get("endpoint") == "/test/protected-xyz")
    assert repeated["risk_score"] == 35 and repeated["risk_level"] == "medium"
    assert repeated["classification"] == "Unauthorized access attempt" and not repeated["likely_mistake"]
    single = next(f for f in result["findings"] if f["evidence"].get("endpoint") == "/test/single")
    assert single["risk_score"] == 12 and single["likely_mistake"] is True
    assert single["assessment"] == "probably_mistake"
    print("Access findings OK: 3 denials = medium, 1 denial = likely mistake")

    scores = [f["risk_score"] for f in result["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert result["summary"]["total"] == sum(result["summary"]["by_level"].values())
    print("Sorting and distribution OK:", result["summary"]["by_level"])

    for bad in (dict(hours=5), dict(limit="x")):
        try:
            classify_findings(db, **bad)
            raise SystemExit(f"should have failed: {bad}")
        except AnomalyError as err:
            print("Rejected", bad, "->", err.code)

    print("ALL CHECKS PASSED")
finally:
    db.rollback()
    db.query(AccessDenial).filter(AccessDenial.endpoint.like("/test/%")).delete(synchronize_session=False)
    db.query(KnownEndpoint).filter(
        KnownEndpoint.ip_address.like("198.51.100.3%") | KnownEndpoint.ip_address.like("198.51.100.4%")
        | KnownEndpoint.ip_address.like("203.0.113.%")
    ).delete(synchronize_session=False)
    if session_row is not None:
        db.query(CaptureSession).filter_by(id=session_row.id).delete()   # packets cascade
    db.commit()
    db.close()