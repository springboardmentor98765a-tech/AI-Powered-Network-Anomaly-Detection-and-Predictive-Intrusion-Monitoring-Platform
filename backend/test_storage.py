import threading
import time
from datetime import datetime, timedelta, timezone

import psutil
from sqlalchemy import func, inspect, select

from app import models  # noqa: F401  (registers Module 1 tables)
from app.database import Base, SessionLocal, engine
from app.monitoring import batch_writer as bw
from app.monitoring.batch_writer import FLUSH_INTERVAL, BatchWriter
from app.monitoring.db_models import CapturedPacket, CaptureSession
from app.monitoring.packet_parser import PacketRecord
from app.monitoring.retention import purge_old_packets
from app.monitoring.session_manager import monitoring_manager
from app.monitoring.tshark import CaptureError, list_interfaces, resolve_interface

TEST_NAME = "TEST-ONLY"


def result(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def fake_record(ts: float, length: int = 100, protocol: str = "HTTPS") -> PacketRecord:
    return PacketRecord(
        timestamp=ts, src_ip="192.168.1.5", dst_ip="142.250.77.14", src_port=50000, dst_port=443,
        transport="TCP", protocol=protocol, basis="dissector", encrypted=True, length=length,
        direction="outgoing", tcp_flags=0x18, stack="eth:ethertype:ip:tcp:tls",
    )


def new_test_session(status: str = "stopped") -> int:
    with SessionLocal() as db:
        row = CaptureSession(interface_id="test", interface_name=TEST_NAME, status=status)
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def count_packets(session_id: int) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(CapturedPacket).where(CapturedPacket.session_id == session_id))


def session_row(session_id: int) -> dict:
    with SessionLocal() as db:
        row = db.get(CaptureSession, session_id)
        return {c.name: getattr(row, c.name) for c in CaptureSession.__table__.columns}


def count_sessions() -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(CaptureSession))


def remove_test_sessions():
    with SessionLocal() as db:
        db.query(CaptureSession).filter(CaptureSession.interface_name == TEST_NAME).delete()
        db.commit()


def leftover_processes() -> list[str]:
    names = []
    for child in psutil.Process().children(recursive=True):
        try:
            if child.name().lower().startswith(("tshark", "dumpcap")):
                names.append(child.name())
        except psutil.Error:
            pass
    return names


def part_a() -> bool:
    print("\n=== PART A: saving with made-up packets ===\n")
    ok_all = True
    Base.metadata.create_all(bind=engine)

    tables = inspect(engine).get_table_names()
    ok_all &= result("capture_sessions" in tables and "captured_packets" in tables, "both Module 2 tables exist")

    now = time.time()

    # 1. Overflow: when too many packets wait, the extras are COUNTED, never hidden
    old_max = bw.MAX_PENDING
    bw.MAX_PENDING = 10
    try:
        w = BatchWriter(session_id=0)          # not started, so nothing is saved
        for i in range(15):
            w.add(fake_record(now + i))
        ok_all &= result(
            w.status()["pending"] == 10 and w.dropped == 5,
            f"overflow is counted (pending={w.status()['pending']}, dropped={w.dropped})",
        )
    finally:
        bw.MAX_PENDING = old_max

    # 2. Many packets are saved in a few batches, not one commit per packet
    sid = new_test_session()
    writer = BatchWriter(sid)
    writer.start()
    expected_bytes = 0
    for i in range(1200):
        writer.add(fake_record(now + i * 0.001, length=100 + (i % 7)))
        expected_bytes += 100 + (i % 7)
    writer.stop()
    row = session_row(sid)
    ok_all &= result(count_packets(sid) == 1200, f"1200 packets saved (database has {count_packets(sid)})")
    ok_all &= result(writer.batches <= 10, f"saved in {writer.batches} batches, not 1200 commits")
    ok_all &= result(row["packets_stored"] == 1200, "session packet total matches the rows")
    ok_all &= result(row["bytes_total"] == expected_bytes, f"session byte total matches ({row['bytes_total']})")

    # 3. A few packets are saved by the timer, without waiting for stop
    sid2 = new_test_session()
    timed = BatchWriter(sid2)
    timed.start()
    for i in range(3):
        timed.add(fake_record(now + i))
    time.sleep(FLUSH_INTERVAL + 1.5)
    ok_all &= result(
        count_packets(sid2) == 3 and timed.stored == 3,
        "3 packets were saved by the timer while still running",
    )
    timed.stop()

    # 4. Retention: a packet older than 24 hours is deleted, a fresh one stays
    sid3 = new_test_session()
    keep = BatchWriter(sid3)
    keep.start()
    keep.add(fake_record(time.time() - 25 * 3600))   # 25 hours old
    keep.add(fake_record(time.time()))               # fresh
    keep.stop()
    ok_all &= result(count_packets(sid3) == 2, "two packets saved (one 25 hours old)")
    removed = purge_old_packets(24)
    ok_all &= result(removed >= 1 and count_packets(sid3) == 1, f"cleanup deleted old packets ({removed}), the fresh one stays")

    # 5. A session left 'running' by a crash is marked 'interrupted'
    sid4 = new_test_session(status="running")
    marked = monitoring_manager.mark_interrupted_sessions()
    row4 = session_row(sid4)
    ok_all &= result(
        marked >= 1 and row4["status"] == "interrupted" and row4["stopped_at"] is not None,
        "a session left running was marked interrupted",
    )

    # 6. A refused start must leave no session row behind
    before = count_sessions()
    try:
        monitoring_manager.start("not-a-real-interface")
        ok_all &= result(False, "invalid interface was accepted")
        monitoring_manager.stop()
    except CaptureError as err:
        ok_all &= result(
            err.code == "invalid_interface" and count_sessions() == before,
            f"invalid interface refused and no session row left ({err.code})",
        )

    remove_test_sessions()
    return ok_all


def part_b() -> bool:
    print("\n=== PART B: real capture saved to PostgreSQL ===\n")
    try:
        interfaces = list_interfaces(force=True)
    except CaptureError as err:
        return result(False, f"[{err.code}] {err.message}")

    print("Interfaces:")
    for i in interfaces:
        state = {True: "UP", False: "down", None: "?"}[i["is_up"]]
        print(f"  {i['index']:>2}. {i['name']:<34} {state:<5} {', '.join(i['ipv4']) or '-'}")

    iface = resolve_interface(input("\nType the interface NAME or NUMBER (for example Wi-Fi): ").strip())
    if iface is None:
        print("That interface is not in the list above.")
        return False

    try:
        started = monitoring_manager.start(iface["id"], user_id=None)
    except CaptureError as err:
        return result(False, f"start: [{err.code}] {err.message}")

    session_id = started["session_id"]
    ok_all = result(session_id is not None, f"monitoring session {session_id} started")

    try:
        monitoring_manager.start(iface["id"])
        ok_all &= result(False, "a second monitoring session was started")
    except CaptureError as err:
        ok_all &= result(err.code == "already_running", f"second start refused ({err.code})")

    print("\nCapturing for 20 seconds. Open a website and run  ping google.com  now...\n")
    for second in range(1, 21):
        time.sleep(1)
        s = monitoring_manager.status()
        st = s["storage"] or {}
        print(
            f"  t={second:>2}s  captured={s['packets_captured']:<6} saved={st.get('stored', 0):<6} "
            f"waiting={st.get('pending', 0):<5} batches={st.get('batches', 0):<3} "
            f"dropped={s['queue_dropped']}+{st.get('dropped', 0)}"
        )

    final = monitoring_manager.stop()
    row = session_row(session_id)

    with SessionLocal() as db:
        by_protocol = db.execute(
            select(CapturedPacket.protocol, func.count(), func.sum(CapturedPacket.length))
            .where(CapturedPacket.session_id == session_id)
            .group_by(CapturedPacket.protocol)
            .order_by(func.count().desc())
        ).all()
        by_direction = db.execute(
            select(CapturedPacket.direction, func.count())
            .where(CapturedPacket.session_id == session_id)
            .group_by(CapturedPacket.direction)
        ).all()
        db_bytes = db.scalar(
            select(func.coalesce(func.sum(CapturedPacket.length), 0)).where(CapturedPacket.session_id == session_id)
        )
        samples = db.execute(
            select(CapturedPacket).where(CapturedPacket.session_id == session_id).order_by(CapturedPacket.id).limit(5)
        ).scalars().all()
        window_start = datetime.now(timezone.utc) - timedelta(minutes=10)
        recent = db.scalar(
            select(func.count()).select_from(CapturedPacket).where(
                CapturedPacket.session_id == session_id,
                CapturedPacket.captured_at >= window_start,
                CapturedPacket.captured_at <= datetime.now(timezone.utc) + timedelta(minutes=1),
            )
        )

    print("\nFrom the database, by protocol:")
    for name, count, size in by_protocol[:8]:
        print(f"  {name:<12}{count:>8} packets{size:>10} bytes")
    print("From the database, by direction:", dict(by_direction))
    print("\nFirst saved rows:")
    for p in samples:
        print(f"  {p.captured_at:%H:%M:%S}  {p.direction:<19} {p.protocol:<7} {p.src_ip}:{p.src_port} -> "
              f"{p.dst_ip}:{p.dst_port}  {p.length}B [{p.basis}]")
    print(f"\nSession record: status={row['status']}, captured={row['packets_captured']}, "
          f"stored={row['packets_stored']}, bytes={row['bytes_total']}\n")

    db_count = count_packets(session_id)
    ok_all &= result(final["status"] == "stopped" and row["status"] == "stopped", "session closed as 'stopped'")
    ok_all &= result(row["stopped_at"] is not None, "stop time was recorded")
    ok_all &= result(final["packets_captured"] > 0, f"real packets were captured ({final['packets_captured']})")
    ok_all &= result(db_count == final["packets_stored"], f"rows in the database = packets saved ({db_count})")
    ok_all &= result(row["packets_stored"] == db_count, "session record matches the rows")
    ok_all &= result(row["bytes_total"] == db_bytes, f"session byte total matches the rows ({db_bytes})")
    ok_all &= result(
        final["packets_captured"]
        == final["packets_stored"] + final["db_dropped"] + final["malformed"] + final["queue_dropped"],
        "captured = saved + dropped + malformed (nothing lost silently)",
    )
    ok_all &= result(final["db_dropped"] == 0 and final["db_errors"] == 0, "the database had no errors")
    ok_all &= result(recent == db_count, "all saved timestamps are correct (within the last 10 minutes)")

    time.sleep(0.5)
    threads = [t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("netshield-")]
    ok_all &= result(not threads, f"no capture or writer threads left {threads or ''}")
    procs = leftover_processes()
    ok_all &= result(not procs, f"no tshark or dumpcap process left {procs or ''}")

    print(f"\n(Session {session_id} stays in the database so you can look at it in pgAdmin.)")
    return ok_all


def main():
    ok_a = part_a()
    ok_b = part_b()
    print("\nALL CHECKS PASSED" if (ok_a and ok_b) else "\nSOME CHECKS FAILED, see the FAIL lines above")


if __name__ == "__main__":
    try:
        main()
    finally:
        monitoring_manager.shutdown()