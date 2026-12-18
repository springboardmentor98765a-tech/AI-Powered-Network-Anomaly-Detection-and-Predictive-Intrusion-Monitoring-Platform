import math
import threading
import time
from datetime import datetime, timezone

import psutil

from app import models  # noqa: F401  (registers Module 1 tables)
from app.database import Base, SessionLocal, engine
from app.monitoring import analytics as an
from app.monitoring import indicators as ind
from app.monitoring import system_health as health
from app.monitoring.analytics import AnalyticsError
from app.monitoring.batch_writer import BatchWriter
from app.monitoring.db_models import CaptureSession
from app.monitoring.packet_parser import PacketRecord
from app.monitoring.session_manager import monitoring_manager
from app.monitoring.tshark import CaptureError, list_interfaces, resolve_interface

TEST_NAME = "TEST-ONLY-INDICATORS"
T0 = (int(time.time()) - 7200) // 10 * 10        # two hours ago, on a 10-second boundary
ME, SERVER, ROUTER = "192.168.1.5", "142.250.77.14", "192.168.1.1"
REQUIRED = {"id", "kind", "title", "start", "end", "observed", "baseline", "threshold", "unit", "explanation", "details", "note"}


def result(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def rec(ts, src, dst, sport, dport, transport, protocol, length, direction, flags=None, basis="dissector", encrypted=False):
    return PacketRecord(
        timestamp=float(ts), src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, transport=transport,
        protocol=protocol, basis=basis, encrypted=encrypted, length=length, direction=direction,
        tcp_flags=flags, stack="test",
    )


def https_out(ts, size=1000):
    return rec(ts, ME, SERVER, 50000, 443, "TCP", "HTTPS", size, "outgoing", 0x18, encrypted=True)


def https_in(ts, size=50000):
    return rec(ts, SERVER, ME, 443, 50000, "TCP", "HTTPS", size, "incoming", 0x10, encrypted=True)


def dns_out(ts):
    return rec(ts, ME, ROUTER, 61000, 53, "UDP", "DNS", 100, "outgoing")


def icmp_out(ts):
    return rec(ts, ME, "8.8.8.8", None, None, "ICMP", "ICMP", 74, "outgoing", basis="header")


def quic_in(ts, size=100):
    return rec(ts, SERVER, ME, 443, 50001, "UDP", "QUIC", size, "incoming")


def make_session(status, started, stopped) -> int:
    with SessionLocal() as db:
        row = CaptureSession(
            interface_id="test", interface_name=TEST_NAME, status=status,
            started_at=datetime.fromtimestamp(started, tz=timezone.utc),
            stopped_at=datetime.fromtimestamp(stopped, tz=timezone.utc) if stopped else None,
            local_addresses=[ME],
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def save(session_id, records) -> BatchWriter:
    writer = BatchWriter(session_id)
    writer.start()
    for r in records:
        writer.add(r)
    writer.stop()
    return writer


def remove_test_sessions():
    with SessionLocal() as db:
        db.query(CaptureSession).filter(CaptureSession.interface_name == TEST_NAME).delete()
        db.commit()


def run(session_id, minutes=None):
    with SessionLocal() as db:
        return ind.indicators(db, session_id, minutes)


def of_kind(res, kind):
    return sorted((i for i in res["indicators"] if i["kind"] == kind), key=lambda i: i["start"])


def ep(value) -> int:
    return int(value.timestamp())


def nonzero(by_kind: dict) -> dict:
    return {k: v for k, v in by_kind.items() if v}


def leftover_processes() -> list[str]:
    names = []
    for child in psutil.Process().children(recursive=True):
        try:
            if child.name().lower().startswith(("tshark", "dumpcap")):
                names.append(child.name())
        except psutil.Error:
            pass
    return names


# ====================================================================================

def build_main() -> list[PacketRecord]:
    R = []
    for s in range(1200):                                   # steady traffic for 20 minutes
        R.append(https_out(T0 + s + 0.1))                   # 1000 bytes per second
        R.append(dns_out(T0 + s + 0.2))                     # 1 DNS packet, 100 bytes per second

    def big(s, count):                                      # count packets of 50,000 bytes coming in
        for i in range(count):
            R.append(https_in(T0 + s + 0.3 + i * 0.01))

    for s in (30, 200, 201, 202, 203, 400, 401, 403, 410):  # 30 is inside the warm-up minute
        big(s, 10)                                          # 500,000 extra bytes in that second
    big(320, 2)                                             # 100,000 bytes: below the 200,000 minimum

    for s in (320, 321):                                    # DNS burst: 150 extra packets per second
        for i in range(150):
            R.append(dns_out(T0 + s + 0.4 + i * 0.002))

    for s in range(100, 130):                               # an ordinary ping: 1 packet per second
        R.append(icmp_out(T0 + s + 0.5))
    for s in (250, 251, 252):                               # ICMP burst: 50 packets per second
        for i in range(50):
            R.append(icmp_out(T0 + s + 0.4 + i * 0.01))

    for s in range(350, 358):                               # QUIC appears for the first time
        R.append(quic_in(T0 + s + 0.6))
    for i in range(3):                                      # NTP: only 3 packets, below the minimum of 5
        R.append(rec(T0 + 450 + i, ME, "129.6.15.28", 50123, 123, "UDP", "NTP", 90, "outgoing"))
    for i in range(2):                                      # ARP, only inside the warm-up minute
        R.append(rec(T0 + 5 + i, None, None, None, None, "ARP", "ARP", 42, "link_layer", basis="header"))

    # A remote address sends connection attempts (SYN only) to 40 different ports on this computer
    for i in range(40):
        R.append(rec(T0 + 500 + i * 0.2, "203.0.113.50", ME, 40000, 1000 + i, "TCP", "TCP", 60, "incoming", 0x02, basis="header"))
    # Decoy: a server REPLYING (SYN+ACK) to 40 different ports of ours. This must NOT be flagged.
    for i in range(40):
        R.append(rec(T0 + 520 + i * 0.2, "151.101.1.1", ME, 443, 60000 + i, "TCP", "TCP", 60, "incoming", 0x12, basis="header"))
    # This computer opens connections to 60 different hosts within 7 seconds
    for i in range(60):
        R.append(rec(T0 + 470 + i * 0.1, ME, f"198.51.100.{i + 1}", 52000 + i, 443, "TCP", "TCP", 60, "outgoing", 0x02, basis="header"))
    # Ordinary browsing: 20 hosts. This must NOT be flagged.
    for i in range(20):
        R.append(rec(T0 + 480 + i * 0.2, ME, f"203.0.113.{101 + i}", 53000 + i, 443, "TCP", "TCP", 60, "outgoing", 0x02, basis="header"))
    return R


def part_a() -> bool:
    print("\n=== PART A: known traffic with deliberate traps ===\n")
    ok = True
    Base.metadata.create_all(bind=engine)
    remove_test_sessions()

    # ---------- the main 20-minute session ----------
    sid = make_session("stopped", T0, T0 + 1200)
    records = build_main()
    writer = save(sid, records)
    ok &= result(writer.stored == len(records) and writer.dropped == 0, f"{len(records)} known packets saved")

    r = run(sid)
    ok &= result(r["status"] == "ready", "the session is past its warm-up, so status is ready")
    expected = {"traffic_spike": 3, "icmp_burst": 1, "dns_burst": 1, "new_protocol": 3, "port_scan_pattern": 1, "host_sweep_pattern": 1}
    ok &= result(nonzero(r["by_kind"]) == expected and r["count"] == 10, f"exactly the expected indicators: {nonzero(r['by_kind'])}")

    sp = of_kind(r, "traffic_spike")
    ok &= result([ep(i["start"]) for i in sp] == [T0 + 200, T0 + 400, T0 + 410], "spikes start at 200, 400 and 410 seconds (not at 30: warm-up; not at 320: too small)")
    ok &= result([ep(i["end"]) for i in sp] == [T0 + 204, T0 + 404, T0 + 411], "spike ends are 204, 404 and 411 (the 3 hits at 400, 401 and 403 merged into one)")
    ok &= result(
        all(i["observed"] == 501100 and i["baseline"] == 1100 and i["threshold"] == 200000 for i in sp),
        "spike numbers: observed 501,100 against a typical 1,100 and a threshold of 200,000",
    )
    ok &= result([i["details"]["total_bytes"] for i in sp] == [2004400, 1504400, 501100], "spike totals match an independent calculation")
    a = sp[0]["details"]
    ok &= result(
        a["top_protocol"] == "HTTPS" and a["top_source"] == SERVER and a["dominant_direction"] == "incoming" and a["bytes_in"] == 2000000,
        f"the first spike explains itself: mostly {a['top_protocol']}, {a['dominant_direction']}, from {a['top_source']}",
    )

    ic = of_kind(r, "icmp_burst")
    ok &= result(
        len(ic) == 1 and ep(ic[0]["start"]) == T0 + 250 and ep(ic[0]["end"]) == T0 + 253
        and ic[0]["observed"] == 50 and ic[0]["baseline"] == 0 and ic[0]["threshold"] == 20
        and ic[0]["details"]["total_packets"] == 150 and ic[0]["details"]["top_source"] == ME,
        "ICMP burst: 50 packets per second for 3 seconds (the normal 1-per-second ping was not flagged)",
    )
    dn = of_kind(r, "dns_burst")
    ok &= result(
        len(dn) == 1 and ep(dn[0]["start"]) == T0 + 320 and ep(dn[0]["end"]) == T0 + 322
        and dn[0]["observed"] == 151 and dn[0]["baseline"] == 1 and dn[0]["threshold"] == 60
        and dn[0]["details"]["total_packets"] == 302,
        "DNS burst: 151 packets per second for 2 seconds against a typical 1",
    )
    names = {i["details"]["protocol"] for i in of_kind(r, "new_protocol")}
    ok &= result(names == {"ICMP", "QUIC", "TCP"}, f"new protocols: {sorted(names)} (NTP had too few packets, ARP appeared during the warm-up)")

    sc = of_kind(r, "port_scan_pattern")
    ok &= result(
        len(sc) == 1 and sc[0]["details"]["src_ip"] == "203.0.113.50" and sc[0]["details"]["dst_ip"] == ME
        and sc[0]["observed"] == 40 and sc[0]["threshold"] == 30 and sc[0]["details"]["source_is_local"] is False,
        "port-scan pattern: 203.0.113.50 tried 40 ports (the 40 SYN+ACK replies were not counted)",
    )
    sw = of_kind(r, "host_sweep_pattern")
    ok &= result(
        len(sw) == 1 and sw[0]["details"]["src_ip"] == ME and sw[0]["observed"] == 60 and sw[0]["threshold"] == 50
        and sw[0]["details"]["source_is_local"] is True,
        "host-sweep pattern: this computer contacted 60 hosts (the ordinary 20 were not flagged)",
    )
    ok &= result(not of_kind(r, "protocol_shift"), "no protocol shift: the latest minute is steady")

    ok &= result(
        all(REQUIRED <= set(i) for i in r["indicators"]) and all(any(c.isdigit() for c in i["explanation"]) for i in r["indicators"]),
        "every indicator has all fields and an explanation with numbers",
    )
    ok &= result(all(i["observed"] >= i["threshold"] for i in r["indicators"]), "every indicator is at or above its own threshold")
    starts = [ep(i["start"]) for i in r["indicators"]]
    ok &= result(starts == sorted(starts, reverse=True), "indicators are listed newest first")
    ok &= result(r["thresholds"]["spike"]["min_bytes_per_second"] == 200000 and "disclaimer" not in r and bool(r["note"]), "the rules and the 'not the same as malicious' note are included")

    # ---------- the 15-minute window cuts off the older events ----------
    r15 = run(sid, 15)
    expected15 = {"traffic_spike": 2, "dns_burst": 1, "new_protocol": 2, "port_scan_pattern": 1, "host_sweep_pattern": 1}
    ok &= result(nonzero(r15["by_kind"]) == expected15, f"15-minute window: only the later events remain {nonzero(r15['by_kind'])}")
    ok &= result(
        {i["details"]["protocol"] for i in of_kind(r15, "new_protocol")} == {"QUIC", "TCP"},
        "15-minute window: ICMP (first seen at 100 s) is no longer 'new'",
    )
    ok &= result(run(sid, 60)["count"] == 10 and run(sid, 120)["count"] == 10, "60 and 120 minute windows still show all 10 events")

    # ---------- a protocol that suddenly takes over ----------
    f0 = T0 + 1300
    fid = make_session("stopped", f0, f0 + 300)
    shift = []
    for s in range(300):
        shift.append(https_out(f0 + s + 0.1))
        shift.append(dns_out(f0 + s + 0.2))
    for s in range(240, 300):                                # 4 QUIC packets per second in the last minute
        for k in range(4):
            shift.append(quic_in(f0 + s + 0.3 + k * 0.1))
    save(fid, shift)
    rf = run(fid)
    sh = of_kind(rf, "protocol_shift")
    ok &= result(
        len(sh) == 1 and sh[0]["details"]["protocol"] == "QUIC" and abs(sh[0]["observed"] - 66.67) < 0.01
        and sh[0]["baseline"] == 0 and sh[0]["threshold"] == 30.0,
        "protocol shift: QUIC jumped from 0% to 66.7% of the latest minute (HTTPS and DNS fell and were not flagged)",
    )
    ok &= result(nonzero(rf["by_kind"]) == {"protocol_shift": 1, "new_protocol": 1}, f"nothing else fired in that session {nonzero(rf['by_kind'])}")

    # ---------- steady traffic must produce nothing ----------
    g0 = T0 + 1700
    gid = make_session("stopped", g0, g0 + 400)
    steady = []
    for s in range(400):
        steady.append(https_out(g0 + s + 0.1))
        steady.append(dns_out(g0 + s + 0.2))
    save(gid, steady)
    rg = run(gid)
    ok &= result(rg["status"] == "ready" and rg["count"] == 0, "steady traffic for 400 seconds produces no indicators")

    # ---------- running sessions ----------
    now0 = int(time.time())
    did = make_session("running", now0 - 20, None)
    early = [https_out(now0 - 20 + s + 0.1) for s in range(17)]
    early += [https_in(now0 - 10 + 0.5 + i * 0.01) for i in range(10)]     # a huge spike, but only 20 seconds in
    save(did, early)
    rd = run(did)
    ok &= result(
        rd["status"] == "warming_up" and rd["count"] == 0 and rd["warmup"]["required_seconds"] == 60 and rd["warmup"]["elapsed_seconds"] >= 19,
        f"a 20-second-old session is still warming up ({rd['warmup']['elapsed_seconds']} of 60 seconds), so nothing is judged",
    )

    eid = make_session("running", now0 - 130, None)
    live = [https_out(now0 - 130 + s + 0.1) for s in range(127)]
    live += [https_in(now0 - 20 + 0.5 + i * 0.01) for i in range(10)]      # 20 seconds ago: judged
    live += [https_in(float(now0) + i * 0.01) for i in range(10)]          # this very second: not judged yet
    save(eid, live)
    re_ = run(eid)
    spikes_e = of_kind(re_, "traffic_spike")
    ok &= result(
        re_["status"] == "ready" and len(spikes_e) == 1 and ep(spikes_e[0]["start"]) == now0 - 20,
        "running session: the spike 20 seconds ago is reported, the newest seconds are left out (not saved yet)",
    )
    with SessionLocal() as db:
        db.query(CaptureSession).filter(CaptureSession.id.in_([did, eid])).update(
            {"status": "stopped", "stopped_at": datetime.now(timezone.utc)}, synchronize_session=False
        )
        db.commit()

    # ---------- errors ----------
    for label, call, code in (
        ("window of 45 minutes", lambda db: ind.indicators(db, sid, 45), "invalid_window"),
        ("session that does not exist", lambda db: ind.indicators(db, 999999999, 15), "session_not_found"),
    ):
        try:
            with SessionLocal() as db:
                call(db)
            ok &= result(False, f"{label} was accepted")
        except AnalyticsError as err:
            ok &= result(err.code == code, f"{label} refused ({err.code})")

    remove_test_sessions()
    return ok


# ====================================================================================

def part_health() -> bool:
    print("\n=== PART B: system health ===\n")
    ok = True
    first = health.read()
    time.sleep(1.5)
    pernic = psutil.net_io_counters(pernic=True)
    nic = next(iter(pernic), None)
    second = health.read(nic)

    ok &= result(0 <= second["cpu"]["percent"] <= 100 and second["cpu"]["cores"] >= 1, f"CPU {second['cpu']['percent']}% of {second['cpu']['cores']} cores")
    m = second["memory"]
    ok &= result(m["total"] > 0 and 0 <= m["used"] <= m["total"] and 0 <= m["percent"] <= 100, f"memory {m['percent']}% of {m['total'] // 2**20} MB")
    d = second["disk"]
    ok &= result(d is not None and d["total"] > 0 and 0 <= d["percent"] <= 100, f"disk {d['path']} {d['percent']}% used" if d else "disk unavailable")
    n1, n2 = first["network"], second["network"]
    ok &= result(n1 is not None and n2["bytes_recv"] >= n1["bytes_recv"] and n2["bytes_sent"] >= n1["bytes_sent"], "network counters never go backwards")
    ok &= result(n2["send_bps"] >= 0 and n2["recv_bps"] >= 0 and math.isfinite(n2["send_bps"]) and math.isfinite(n2["recv_bps"]), f"network rates are valid (down {n2['recv_bps'] / 1000:.1f} kbit/s, up {n2['send_bps'] / 1000:.1f} kbit/s)")
    ok &= result(nic is None or (second["interface"] and second["interface"]["name"] == nic), "a named interface returns its own counters")
    ok &= result(second["process"]["memory_rss"] > 0 and second["process"]["threads"] >= 1, "backend process memory and threads are reported")
    ok &= result(second["sampled_at"] > first["sampled_at"], "readings carry a timestamp")
    return ok


# ====================================================================================

def part_c() -> bool:
    print("\n=== PART C: real capture for 80 seconds ===\n")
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
        sid = monitoring_manager.start(iface["id"], user_id=None)["session_id"]
    except CaptureError as err:
        return result(False, f"start: [{err.code}] {err.message}")

    print("\nUse the network normally for 80 seconds.")
    print("For a visible spike, start a video or a large download during the last 40 seconds.\n")

    early = None
    for second in range(1, 81):
        time.sleep(1)
        if second == 30:
            with SessionLocal() as db:
                early = ind.indicators(db, sid, 15)
            print(f"  t=30s  status: {early['status']} ({early['warmup']['elapsed_seconds']} of {early['warmup']['required_seconds']} seconds of warm-up)")
        elif second % 10 == 0:
            s = monitoring_manager.status()
            print(f"  t={second:>2}s  captured={s['packets_captured']:<6} saved={(s['storage'] or {}).get('stored', 0)}")

    final = monitoring_manager.stop()
    res = run(sid)
    h = health.read(iface["name"])

    print(f"\nIndicators found: {res['count']}  {nonzero(res['by_kind'])}")
    for item in res["indicators"][:10]:
        t0 = item["start"].astimezone().strftime("%H:%M:%S")
        print(f"  [{item['kind']}] {t0}  observed {item['observed']} vs threshold {item['threshold']} {item['unit']}")
        print(f"      {item['explanation']}")
    print(f"\nSystem health: CPU {h['cpu']['percent']}%, memory {h['memory']['percent']}%, "
          f"disk {h['disk']['percent'] if h['disk'] else '?'}%, "
          f"interface down {h['interface']['recv_bps'] / 1000 if h['interface'] else 0:.1f} kbit/s\n")

    ok = True
    ok &= result(early is not None and early["status"] == "warming_up" and early["count"] == 0, "at 30 seconds the session was still warming up")
    ok &= result(res["status"] == "ready", "after 80 seconds the session was evaluated")
    ok &= result(res["count"] == len(res["indicators"]) == sum(res["by_kind"].values()), "indicator counts add up")
    ok &= result(all(REQUIRED <= set(i) for i in res["indicators"]), "every indicator has all fields")
    ok &= result(all(i["observed"] >= i["threshold"] for i in res["indicators"]), "every indicator is at or above its own threshold")
    lo = an._aware(res["session"]["started_at"]).timestamp() - 1
    hi = an._aware(res["window"]["end"]).timestamp() + 12
    ok &= result(all(lo <= i["start"].timestamp() <= hi for i in res["indicators"]), "every indicator lies inside the session")
    ok &= result(all(any(c.isdigit() for c in i["explanation"]) for i in res["indicators"]), "every explanation contains its numbers")
    ok &= result(final["packets_stored"] > 0 and final["db_dropped"] == 0 and final["queue_dropped"] == 0, f"{final['packets_stored']} packets saved, nothing dropped")
    ok &= result(h["cpu"]["percent"] <= 100 and h["interface"] is not None, "system health was read for the selected interface")

    time.sleep(0.5)
    threads = [t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("netshield-")]
    ok &= result(not threads, f"no capture or writer threads left {threads or ''}")
    procs = leftover_processes()
    ok &= result(not procs, f"no tshark or dumpcap process left {procs or ''}")
    print(f"\n(Session {sid} stays in the database.)")
    return ok


def main():
    ok_a = part_a()
    ok_b = part_health()
    ok_c = part_c()
    print("\nALL CHECKS PASSED" if (ok_a and ok_b and ok_c) else "\nSOME CHECKS FAILED, see the FAIL lines above")


if __name__ == "__main__":
    try:
        main()
    finally:
        monitoring_manager.shutdown()
        remove_test_sessions()