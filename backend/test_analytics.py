import threading
import time
from datetime import datetime, timedelta, timezone

import psutil
from sqlalchemy import func, select

from app import models  # noqa: F401  (registers Module 1 tables)
from app.database import Base, SessionLocal, engine
from app.monitoring import analytics as an
from app.monitoring.analytics import AnalyticsError
from app.monitoring.batch_writer import BatchWriter
from app.monitoring.db_models import CapturedPacket, CaptureSession
from app.monitoring.packet_parser import PacketRecord
from app.monitoring.session_manager import monitoring_manager
from app.monitoring.tshark import CaptureError, list_interfaces, resolve_interface

TEST_NAME = "TEST-ONLY-ANALYTICS"
END_TS = int(time.time()) - 300          # the fake session "stopped" 5 minutes ago
START_TS = END_TS - 90 * 60              # ...after running for 90 minutes
LOCAL = ["192.168.1.5", "2001:db8::5"]


def result(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def rec(ts, src, dst, sport, dport, transport, protocol, basis, encrypted, length, direction, flags=None):
    return PacketRecord(
        timestamp=float(ts), src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
        transport=transport, protocol=protocol, basis=basis, encrypted=encrypted,
        length=length, direction=direction, tcp_flags=flags, stack="test",
    )


def build_fake() -> list[PacketRecord]:
    out = []
    for i in range(20):   # outgoing HTTPS, 20 x 1000 bytes
        out.append(rec(END_TS - 60 - i * 10, "192.168.1.5", "142.250.77.14", 50000, 443,
                       "TCP", "HTTPS", "dissector", True, 1000, "outgoing", 0x18))
    for i in range(10):   # incoming HTTPS, 10 x 2000 bytes
        out.append(rec(END_TS - 65 - i * 10, "142.250.77.14", "192.168.1.5", 443, 50000,
                       "TCP", "HTTPS", "dissector", True, 2000, "incoming", 0x18))
    for i in range(5):    # outgoing DNS, 5 x 100 bytes
        out.append(rec(END_TS - 70 - i * 10, "192.168.1.5", "192.168.1.1", 61000, 53,
                       "UDP", "DNS", "dissector", False, 100, "outgoing"))
    for i in range(4):    # incoming QUIC (only a port guess), 4 x 1200 bytes
        out.append(rec(END_TS - 75 - i * 10, "2607:6bc0::10", "2001:db8::5", 443, 50000,
                       "UDP", "QUIC", "port_guess", False, 1200, "incoming"))
    for i in range(3):    # ARP, 3 x 42 bytes, no IP addresses
        out.append(rec(END_TS - 80 - i * 10, None, None, None, None,
                       "ARP", "ARP", "header", False, 42, "link_layer"))
    for i in range(2):    # mDNS multicast, 2 x 90 bytes
        out.append(rec(END_TS - 85 - i * 10, "192.168.1.20", "224.0.0.251", 5353, 5353,
                       "UDP", "mDNS", "dissector", False, 90, "broadcast_multicast"))
    for i in range(6):    # older HTTP, about 40 minutes before the end
        out.append(rec(END_TS - 40 * 60 - i * 5, "93.184.216.34", "192.168.1.5", 80, 52000,
                       "TCP", "HTTP", "dissector", False, 500, "incoming", 0x10))
    for i in range(2):    # very old NTP, about 80 minutes before the end
        out.append(rec(END_TS - 80 * 60 - i * 5, "192.168.1.5", "129.6.15.28", 50123, 123,
                       "UDP", "NTP", "dissector", False, 800, "outgoing"))
    return out


def window_rows(fake, minutes):
    start = max(START_TS, END_TS - minutes * 60) if minutes else START_TS
    return [r for r in fake if start <= r.timestamp <= END_TS]


def exp_summary(rows):
    return {
        "packets": len(rows),
        "bytes": sum(r.length for r in rows),
        "dir": {d: (sum(1 for r in rows if r.direction == d), sum(r.length for r in rows if r.direction == d))
                for d in an.DIRECTIONS},
        "sources": len({r.src_ip for r in rows if r.src_ip}),
        "destinations": len({r.dst_ip for r in rows if r.dst_ip}),
        "hosts": len({ip for r in rows for ip in (r.src_ip, r.dst_ip) if ip}),
    }


def save_packets(session_id, records) -> BatchWriter:
    writer = BatchWriter(session_id)
    writer.start()
    for r in records:
        writer.add(r)
    writer.stop()
    return writer


def make_session(status, started, stopped) -> int:
    with SessionLocal() as db:
        row = CaptureSession(
            interface_id="test", interface_name=TEST_NAME, status=status,
            started_at=datetime.fromtimestamp(started, tz=timezone.utc),
            stopped_at=datetime.fromtimestamp(stopped, tz=timezone.utc) if stopped else None,
            local_addresses=LOCAL,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def remove_test_sessions():
    with SessionLocal() as db:
        db.query(CaptureSession).filter(CaptureSession.interface_name == TEST_NAME).delete()
        db.commit()


def search(sid, **kw):
    with SessionLocal() as db:
        return an.search_packets(db, sid, **kw)


def starts_with(r, prefix):
    return bool((r.src_ip and r.src_ip.startswith(prefix)) or (r.dst_ip and r.dst_ip.startswith(prefix)))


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

def part_a() -> bool:
    print("\n=== PART A: 52 known packets, every answer checked ===\n")
    ok = True
    Base.metadata.create_all(bind=engine)
    remove_test_sessions()

    fake = build_fake()
    sid = make_session("stopped", START_TS, END_TS)
    writer = save_packets(sid, fake)
    ok &= result(writer.stored == len(fake) and writer.dropped == 0, f"{len(fake)} known packets saved")

    # ---- summary for every window ----
    for minutes, want_p, want_b in ((15, 44, 45606), (30, 44, 45606), (60, 50, 48606), (120, 52, 50206), (None, 52, 50206)):
        label = f"window {minutes or 'all'}"
        with SessionLocal() as db:
            s = an.summary(db, sid, minutes)
        exp = exp_summary(window_rows(fake, minutes))
        ok &= result(
            s["totals"]["packets"] == exp["packets"] == want_p and s["totals"]["bytes"] == exp["bytes"] == want_b,
            f"{label}: {s['totals']['packets']} packets, {s['totals']['bytes']} bytes",
        )
        ok &= result(
            all(s["direction"][d]["packets"] == exp["dir"][d][0] and s["direction"][d]["bytes"] == exp["dir"][d][1]
                for d in an.DIRECTIONS),
            f"{label}: direction split matches",
        )
        ok &= result(
            (s["unique"]["sources"], s["unique"]["destinations"], s["unique"]["hosts"])
            == (exp["sources"], exp["destinations"], exp["hosts"]),
            f"{label}: unique sources, destinations and hosts match",
        )

    # ---- top IPs, window end, rates for a stopped session ----
    with SessionLocal() as db:
        s15 = an.summary(db, sid, 15)
    top = s15["top_sources"]
    ok &= result(
        top[0]["ip"] == "192.168.1.5" and top[0]["bytes"] == 20500 and top[0]["packets"] == 25
        and top[0]["peers"] == 2 and top[0]["is_local"] is True,
        "top source is this computer: 20500 bytes, 25 packets, 2 peers, flagged as local",
    )
    ok &= result(top[1]["ip"] == "142.250.77.14" and top[1]["is_local"] is False, "second source is the remote server")
    ok &= result(
        {d["ip"] for d in s15["top_destinations"][:2]} == {"142.250.77.14", "192.168.1.5"},
        "top destinations are the two HTTPS endpoints",
    )
    ok &= result(s15["rates"] is None, "a stopped session has no live rate")
    ok &= result(
        abs(s15["window"]["end"].timestamp() - END_TS) < 1,
        "the window ends at the stop time, not at 'now'",
    )

    # ---- protocol statistics ----
    with SessionLocal() as db:
        ps = an.protocol_stats(db, sid, 15)
    rows15 = window_rows(fake, 15)
    exp_p = {}
    for r in rows15:
        e = exp_p.setdefault(r.protocol, [0, 0, 0, 0])
        e[0] += 1
        e[1] += r.length
        e[2] += int(r.basis == "port_guess")
        e[3] += int(r.encrypted)
    got_p = {p["protocol"]: [p["packets"], p["bytes"], p["guessed_packets"], p["encrypted_packets"]] for p in ps["protocols"]}
    ok &= result(got_p == exp_p, f"protocol counts, bytes, guesses and encrypted match ({len(got_p)} protocols)")
    ok &= result(
        abs(sum(p["pct_packets"] for p in ps["protocols"]) - 100) < 0.2
        and abs(sum(p["pct_bytes"] for p in ps["protocols"]) - 100) < 0.2,
        "protocol percentages add up to 100",
    )
    ok &= result(
        got_p["QUIC"][2] == 4 and got_p["QUIC"][3] == 0 and got_p["HTTPS"][3] == 30,
        "QUIC is counted as a guess and not encrypted, HTTPS as confirmed encrypted",
    )
    exp_t = {}
    for r in rows15:
        exp_t.setdefault(r.transport, [0, 0])
        exp_t[r.transport][0] += 1
        exp_t[r.transport][1] += r.length
    got_t = {t["transport"]: [t["packets"], t["bytes"]] for t in ps["transports"]}
    ok &= result(got_t == exp_t, f"transport split matches {got_t}")
    ports = {p["port"]: p for p in ps["top_ports"]}
    ok &= result(
        ps["top_ports"][0]["port"] == 443 and ps["top_ports"][0]["packets"] == 20
        and ps["top_ports"][0]["protocol"] == "HTTPS" and ports[50000]["packets"] == 14,
        "top destination ports: 443 first with 20 packets, 50000 with 14",
    )

    # ---- timeline ----
    with SessionLocal() as db:
        tl = an.timeline(db, sid, 15)
    b = tl["bucket_seconds"]
    first = int((END_TS - 900) // b) * b
    last = int(END_TS // b) * b
    epochs = [p["epoch"] for p in tl["points"]]
    ok &= result(
        len(epochs) == (last - first) // b + 1 and all(epochs[i + 1] - epochs[i] == b for i in range(len(epochs) - 1)),
        f"timeline has {len(epochs)} continuous {b}-second buckets (empty ones included)",
    )
    exp_b = {}
    for r in rows15:
        e = exp_b.setdefault(int(r.timestamp // b) * b, [0, 0, 0, 0])
        if r.direction == "incoming":
            e[0] += r.length
        elif r.direction == "outgoing":
            e[1] += r.length
        else:
            e[2] += r.length
        e[3] += 1
    ok &= result(
        all([p["bytes_in"], p["bytes_out"], p["bytes_other"], p["packets_total"]] == exp_b.get(p["epoch"], [0, 0, 0, 0])
            for p in tl["points"]),
        "every bucket matches an independent calculation",
    )
    ok &= result(
        sum(p["bytes_total"] for p in tl["points"]) == 45606 and sum(p["packets_total"] for p in tl["points"]) == 44,
        "timeline totals equal the summary (44 packets, 45606 bytes)",
    )
    for label, args in (("bucket size 7 s", (15, 7)), ("1081 buckets", (120, 5))):
        try:
            with SessionLocal() as db:
                an.timeline(db, sid, *args)
            ok &= result(False, f"{label} was accepted")
        except AnalyticsError as err:
            ok &= result(err.code == "invalid_bucket", f"{label} refused ({err.code})")

    # ---- packet search ----
    res = search(sid, minutes=15, limit=10)
    times = [i["time"] for i in res["items"]]
    ok &= result(res["total"] == 44 and len(res["items"]) == 10, "search: 44 packets in the window, first page has 10")
    ok &= result(times == sorted(times, reverse=True), "search: newest packet first")
    ok &= result(len(search(sid, minutes=15, limit=10, offset=40)["items"]) == 4, "search: last page has the 4 remaining packets")

    def count(pred, minutes=15):
        return sum(1 for r in window_rows(fake, minutes) if pred(r))

    tests = [
        ("protocol 'https' (any capitalization)", dict(minutes=15, protocol="https"), count(lambda r: r.protocol == "HTTPS")),
        ("protocol 'TCP' (matches the transport)", dict(minutes=15, protocol="TCP"), count(lambda r: r.transport == "TCP")),
        ("protocol 'arp'", dict(minutes=15, protocol="arp"), count(lambda r: r.protocol == "ARP")),
        ("port 443 (either side)", dict(minutes=15, port=443), count(lambda r: 443 in (r.src_port, r.dst_port))),
        ("port 53", dict(minutes=15, port=53), count(lambda r: 53 in (r.src_port, r.dst_port))),
        ("full IP 142.250.77.14", dict(minutes=15, ip="142.250.77.14"), count(lambda r: "142.250.77.14" in (r.src_ip, r.dst_ip))),
        ("IP start 192.168.1.", dict(minutes=15, ip="192.168.1."), count(lambda r: starts_with(r, "192.168.1."))),
        ("IPv6 start 2001:db8", dict(minutes=15, ip="2001:db8"), count(lambda r: starts_with(r, "2001:db8"))),
        ("source IP 192.168.1.5", dict(minutes=15, src_ip="192.168.1.5"), count(lambda r: r.src_ip == "192.168.1.5")),
        ("destination IP 192.168.1.5", dict(minutes=15, dst_ip="192.168.1.5"), count(lambda r: r.dst_ip == "192.168.1.5")),
        ("direction link_layer", dict(minutes=15, direction="link_layer"), count(lambda r: r.direction == "link_layer")),
        ("HTTPS and incoming together", dict(minutes=15, protocol="HTTPS", direction="incoming"),
         count(lambda r: r.protocol == "HTTPS" and r.direction == "incoming")),
    ]
    for label, kw, want in tests:
        got = search(sid, **kw)["total"]
        ok &= result(got == want and want > 0, f"search by {label}: {got} found (expected {want})")

    lo, hi = END_TS - 45 * 60, END_TS - 30 * 60
    got = search(
        sid, date_from=datetime.fromtimestamp(lo, tz=timezone.utc), date_to=datetime.fromtimestamp(hi, tz=timezone.utc)
    )["total"]
    want = sum(1 for r in fake if lo <= r.timestamp <= hi)
    ok &= result(got == want and want > 0, f"search by date range: {got} found (expected {want})")

    # ---- validation ----
    def with_db(fn):
        def run():
            with SessionLocal() as db:
                return fn(db)
        return run

    bad = [
        ("IP with unsafe characters", with_db(lambda db: an.search_packets(db, sid, ip="1.1.1.1'; DROP TABLE users;--")), "invalid_ip"),
        ("IP without a dot or colon", with_db(lambda db: an.search_packets(db, sid, ip="192")), "invalid_ip"),
        ("source IP that is not an IP", with_db(lambda db: an.search_packets(db, sid, src_ip="hello")), "invalid_ip"),
        ("protocol with unsafe characters", with_db(lambda db: an.search_packets(db, sid, protocol="tcp;drop")), "invalid_protocol"),
        ("port 70000", with_db(lambda db: an.search_packets(db, sid, port=70000)), "invalid_port"),
        ("unknown direction", with_db(lambda db: an.search_packets(db, sid, direction="sideways")), "invalid_direction"),
        ("page size 1000", with_db(lambda db: an.search_packets(db, sid, limit=1000)), "invalid_limit"),
        ("negative offset", with_db(lambda db: an.search_packets(db, sid, offset=-1)), "invalid_limit"),
        ("window of 45 minutes", with_db(lambda db: an.summary(db, sid, 45)), "invalid_window"),
        ("session that does not exist", with_db(lambda db: an.summary(db, 999999999, 15)), "session_not_found"),
    ]
    for label, call, code in bad:
        try:
            call()
            ok &= result(False, f"{label} was accepted")
        except AnalyticsError as err:
            ok &= result(err.code == code, f"{label} refused ({err.code})")

    # ---- live rate of a running session ----
    now = time.time()
    run_id = make_session("running", now - 120, None)
    live = []
    for i in range(10):   # outgoing, 9 s ago, inside the rate span
        live.append(rec(now - 9, "192.168.1.5", "142.250.77.14", 50000, 443, "TCP", "HTTPS", "dissector", True, 1000, "outgoing"))
    for i in range(5):    # incoming, 7 s ago, inside the rate span
        live.append(rec(now - 7, "142.250.77.14", "192.168.1.5", 443, 50000, "TCP", "HTTPS", "dissector", True, 2000, "incoming"))
    live.append(rec(now - 0.5, "192.168.1.5", "142.250.77.14", 50000, 443, "TCP", "HTTPS", "dissector", True, 5000, "outgoing"))   # too new
    live.append(rec(now - 30, "192.168.1.5", "142.250.77.14", 50000, 443, "TCP", "HTTPS", "dissector", True, 1000, "outgoing"))   # too old
    save_packets(run_id, live)
    with SessionLocal() as db:
        rate = an.summary(db, run_id, 15)["rates"]
    ok &= result(rate is not None, "a running session reports a live rate")
    if rate is not None:
        ok &= result(
            abs(rate["upload_bps"] - 8000) < 1e-6 and abs(rate["download_bps"] - 8000) < 1e-6,
            f"upload {rate['upload_bps']:.0f} and download {rate['download_bps']:.0f} bits/s "
            "(the newest 3 seconds and older packets are left out)",
        )
    with SessionLocal() as db:
        db.query(CaptureSession).filter(CaptureSession.id == run_id).update(
            {"status": "stopped", "stopped_at": datetime.now(timezone.utc)}
        )
        db.commit()
    with SessionLocal() as db:
        ok &= result(an.summary(db, run_id, 15)["rates"] is None, "the rate disappears once the session stops")

    # ---- sessions list ----
    with SessionLocal() as db:
        listing = an.list_sessions(db, 100)
    mine = [s for s in listing if s["id"] == sid]
    ok &= result(
        len(mine) == 1 and mine[0]["status"] == "stopped" and mine[0]["packets_stored"] == len(fake)
        and mine[0]["interface"] == TEST_NAME,
        "the sessions list includes the test session with its totals",
    )

    remove_test_sessions()
    return ok


# ====================================================================================

def part_b() -> bool:
    print("\n=== PART B: real capture, every view must agree ===\n")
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

    print("\nCapturing for 25 seconds. Open a website and run  ping google.com  now...\n")
    seen_packets = []
    live_rate = None
    for second in range(1, 26):
        time.sleep(1)
        if second in (10, 17, 25):
            with SessionLocal() as db:
                s = an.summary(db, sid, 15)
            seen_packets.append(s["totals"]["packets"])
            live_rate = s["rates"]
            if live_rate:
                print(f"  t={second:>2}s  {s['totals']['packets']:>5} packets  {s['totals']['bytes']:>8} bytes   "
                      f"download {live_rate['download_bps'] / 1000:8.1f} kbit/s   upload {live_rate['upload_bps'] / 1000:8.1f} kbit/s")
            else:
                print(f"  t={second:>2}s  {s['totals']['packets']:>5} packets (no rate)")

    final = monitoring_manager.stop()

    with SessionLocal() as db:
        s = an.summary(db, sid, None)
        ps = an.protocol_stats(db, sid, None)
        tl = an.timeline(db, sid, None)
        found = an.search_packets(db, sid, limit=10)
        listing = an.list_sessions(db, 5)
        stored = db.scalar(select(func.count()).select_from(CapturedPacket).where(CapturedPacket.session_id == sid))
        db_bytes = db.scalar(select(func.coalesce(func.sum(CapturedPacket.length), 0)).where(CapturedPacket.session_id == sid))

    print("\nProtocols (whole session):")
    print(f"  {'protocol':<12}{'packets':>8}{'bytes':>9}{'% pkts':>8}{'% bytes':>9}{'guessed':>9}{'encrypted':>11}")
    for p in ps["protocols"][:8]:
        print(f"  {p['protocol']:<12}{p['packets']:>8}{p['bytes']:>9}{p['pct_packets']:>8}{p['pct_bytes']:>9}"
              f"{p['guessed_packets']:>9}{p['encrypted_packets']:>11}")
    print("\nTop sources:")
    for t in s["top_sources"][:5]:
        print(f"  {t['ip']:<42}{t['packets']:>6} packets {t['bytes']:>8} bytes  peers={t['peers']}  {'(this computer)' if t['is_local'] else ''}")
    print("Top destination ports:", [(p["port"], p["protocol"], p["packets"]) for p in ps["top_ports"][:5]])
    print("Direction:", {d: v["packets"] for d, v in s["direction"].items() if v["packets"]})
    print(f"Timeline: {len(tl['points'])} points of {tl['bucket_seconds']} seconds\n")

    ok = True
    n, b = s["totals"]["packets"], s["totals"]["bytes"]
    ok &= result(n > 0, f"real packets were analysed ({n})")
    ok &= result(n == stored == final["packets_stored"], f"summary = rows in the database = packets saved ({n})")
    ok &= result(b == db_bytes, f"summary bytes = bytes in the database ({b})")
    ok &= result(sum(p["packets"] for p in ps["protocols"]) == n, "protocol packet counts add up to the total")
    ok &= result(sum(p["bytes"] for p in ps["protocols"]) == b, "protocol byte counts add up to the total")
    ok &= result(sum(t["packets"] for t in ps["transports"]) == n, "transport counts add up to the total")
    ok &= result(sum(d["packets"] for d in s["direction"].values()) == n, "direction packet counts add up to the total")
    ok &= result(sum(d["bytes"] for d in s["direction"].values()) == b, "direction byte counts add up to the total")
    ok &= result(sum(p["packets_total"] for p in tl["points"]) == n, "timeline packets add up to the total")
    ok &= result(sum(p["bytes_total"] for p in tl["points"]) == b, "timeline bytes add up to the total")
    ok &= result(found["total"] == n, "search with no filter finds every packet")
    times = [i["time"] for i in found["items"]]
    ok &= result(len(times) == min(10, n) and times == sorted(times, reverse=True), "first search page is newest first")
    ok &= result(abs(sum(p["pct_packets"] for p in ps["protocols"]) - 100) < 0.2, "protocol percentages add up to 100")
    ok &= result(sum(t["bytes"] for t in s["top_sources"]) <= b, "top source bytes never exceed the total")
    ok &= result(any(t["is_local"] for t in s["top_sources"] + s["top_destinations"]), "this computer appears in the top lists, flagged as local")
    ok &= result(seen_packets == sorted(seen_packets) and seen_packets[-1] > 0, f"totals grew while running {seen_packets}")
    ok &= result(live_rate is not None and live_rate["total_bps"] >= 0, "a live rate was reported while running")
    ok &= result(s["rates"] is None, "no live rate after stopping")
    ok &= result(any(x["id"] == sid for x in listing), "the session appears in the sessions list")
    ok &= result(final["db_dropped"] == 0 and final["queue_dropped"] == 0, "nothing was dropped")

    time.sleep(0.5)
    threads = [t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("netshield-")]
    ok &= result(not threads, f"no capture or writer threads left {threads or ''}")
    procs = leftover_processes()
    ok &= result(not procs, f"no tshark or dumpcap process left {procs or ''}")
    print(f"\n(Session {sid} stays in the database.)")
    return ok


def main():
    ok_a = part_a()
    ok_b = part_b()
    print("\nALL CHECKS PASSED" if (ok_a and ok_b) else "\nSOME CHECKS FAILED, see the FAIL lines above")


if __name__ == "__main__":
    try:
        main()
    finally:
        monitoring_manager.shutdown()
        remove_test_sessions()