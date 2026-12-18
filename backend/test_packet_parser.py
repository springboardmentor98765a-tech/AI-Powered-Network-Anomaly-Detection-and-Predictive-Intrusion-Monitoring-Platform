import time
from collections import Counter

from app.monitoring.capture_service import capture_service
from app.monitoring.packet_parser import PacketParser, flags_to_text
from app.monitoring.tshark import CaptureError, list_interfaces, resolve_interface


def result(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def line(src4="", dst4="", src6="", dst6="", tsp="", tdp="", usp="", udp="", stack="", size=66, flags=""):
    """Build one captured line in the same 12-field format TShark prints."""
    return "\t".join(
        ["1763700000.123", src4, dst4, src6, dst6, str(tsp), str(tdp), str(usp), str(udp), stack, str(size), flags]
    )


FAKE_INTERFACE = {
    "id": "fake", "name": "Test-Offline-Adapter",
    "ipv4": ["192.168.1.5"], "ipv6": ["fe80::1"], "is_loopback": False,
}

# (what we test, the captured line, the answers we expect)
CASES = [
    ("Outgoing HTTPS data (TLS recognised)",
     line(src4="192.168.1.5", dst4="142.250.77.14", tsp=52344, tdp=443,
          stack="eth:ethertype:ip:tcp:tls", flags="0x00000018"),
     dict(protocol="HTTPS", basis="dissector", transport="TCP", direction="outgoing",
          encrypted=True, src_port=52344, dst_port=443, tcp_flags=0x18)),

    ("Incoming bare ACK on port 443 (only a guess)",
     line(src4="142.250.77.14", dst4="192.168.1.5", tsp=443, tdp=52344,
          stack="eth:ethertype:ip:tcp", size=60, flags="0x00000010"),
     dict(protocol="HTTPS", basis="port_guess", transport="TCP", direction="incoming",
          encrypted=False, src_port=443, dst_port=52344, tcp_flags=0x10)),

    ("Plain HTTP request",
     line(src4="192.168.1.5", dst4="93.184.216.34", tsp=52000, tdp=80,
          stack="eth:ethertype:ip:tcp:http", size=300, flags="0x00000018"),
     dict(protocol="HTTP", basis="dissector", transport="TCP", direction="outgoing",
          encrypted=False, src_port=52000, dst_port=80)),

    ("Unknown TCP on high ports",
     line(src4="192.168.1.5", dst4="203.0.113.9", tsp=50001, tdp=50002,
          stack="eth:ethertype:ip:tcp", flags="0x00000010"),
     dict(protocol="TCP", basis="header", transport="TCP", direction="outgoing",
          encrypted=False, src_port=50001, dst_port=50002)),

    ("DNS query",
     line(src4="192.168.1.5", dst4="192.168.1.1", usp=61234, udp=53,
          stack="eth:ethertype:ip:udp:dns", size=74),
     dict(protocol="DNS", basis="dissector", transport="UDP", direction="outgoing",
          encrypted=False, src_port=61234, dst_port=53)),

    ("QUIC recognised by TShark",
     line(src4="192.168.1.5", dst4="142.250.77.14", usp=50000, udp=443,
          stack="eth:ethertype:ip:udp:quic", size=1292),
     dict(protocol="QUIC", basis="dissector", transport="UDP", direction="outgoing",
          encrypted=True, src_port=50000, dst_port=443)),

    ("UDP 443 with no QUIC detail (only a guess)",
     line(src4="142.250.77.14", dst4="192.168.1.5", usp=443, udp=50000,
          stack="eth:ethertype:ip:udp", size=80),
     dict(protocol="QUIC", basis="port_guess", transport="UDP", direction="incoming",
          encrypted=False, src_port=443, dst_port=50000)),

    ("ICMP echo request",
     line(src4="192.168.1.5", dst4="8.8.8.8", stack="eth:ethertype:ip:icmp:data", size=74),
     dict(protocol="ICMP", basis="header", transport="ICMP", direction="outgoing",
          encrypted=False, src_port=None, dst_port=None)),

    ("ICMP error that carries a copy of a TCP header: no ports",
     line(src4="203.0.113.9", dst4="192.168.1.5", tsp=443, tdp=50000,
          stack="eth:ethertype:ip:icmp:ip:tcp", size=70),
     dict(protocol="ICMP", basis="header", transport="ICMP", direction="incoming",
          src_port=None, dst_port=None, tcp_flags=None)),

    ("ARP has no IP addresses",
     line(stack="eth:ethertype:arp", size=42),
     dict(protocol="ARP", basis="header", transport="ARP", direction="link_layer",
          src_port=None, dst_port=None)),

    ("IPv6 neighbour discovery to a multicast group",
     line(src6="fe80::abcd", dst6="ff02::1", stack="eth:ethertype:ipv6:icmpv6", size=86),
     dict(protocol="ICMPv6", basis="header", transport="ICMPv6", direction="broadcast_multicast")),

    ("IPv6 HTTPS coming to us",
     line(src6="2001:db8::5", dst6="fe80::1", tsp=443, tdp=50000,
          stack="eth:ethertype:ipv6:tcp:tls", size=1400, flags="0x00000018"),
     dict(protocol="HTTPS", basis="dissector", transport="TCP", direction="incoming", encrypted=True)),

    ("mDNS to the multicast group",
     line(src4="192.168.1.20", dst4="224.0.0.251", usp=5353, udp=5353,
          stack="eth:ethertype:ip:udp:mdns", size=90),
     dict(protocol="mDNS", basis="dissector", transport="UDP", direction="broadcast_multicast")),

    ("DHCP to the broadcast address",
     line(src4="0.0.0.0", dst4="255.255.255.255", usp=68, udp=67,
          stack="eth:ethertype:ip:udp:dhcp", size=342),
     dict(protocol="DHCP", basis="dissector", transport="UDP", direction="broadcast_multicast")),

    ("Traffic inside this computer",
     line(src4="192.168.1.5", dst4="192.168.1.5", usp=5000, udp=5001, stack="eth:ethertype:ip:udp"),
     dict(protocol="UDP", basis="header", transport="UDP", direction="local")),

    ("Packet that is neither from nor to us",
     line(src4="10.0.0.1", dst4="10.0.0.2", tsp=50001, tdp=50002, stack="eth:ethertype:ip:tcp"),
     dict(protocol="TCP", basis="header", transport="TCP", direction="unattributed")),

    ("ESP (IPsec) packet",
     line(src4="203.0.113.9", dst4="192.168.1.5", stack="eth:ethertype:ip:esp", size=130),
     dict(protocol="ESP", basis="header", transport="Other", direction="incoming",
          encrypted=True, src_port=None, dst_port=None)),
]


def part_a() -> bool:
    print("\n=== PART A: parser checks with known lines (no network needed) ===\n")
    parser = PacketParser(FAKE_INTERFACE)
    ok_all = True

    for label, text, expected in CASES:
        record = parser.parse(text)
        if record is None:
            ok_all &= result(False, f"{label}: the line was rejected")
            continue
        wrong = [
            f"{key}: expected {want!r}, got {getattr(record, key)!r}"
            for key, want in expected.items()
            if getattr(record, key) != want
        ]
        ok_all &= result(not wrong, label + ("" if not wrong else "  ->  " + "; ".join(wrong)))

    ok_all &= result(flags_to_text(0x12) == "SYN,ACK", "TCP flags 0x12 are shown as SYN,ACK")

    before = parser.malformed
    bad1 = parser.parse("this is not a packet line")
    bad2 = parser.parse(line(src4="1.1.1.1", dst4="2.2.2.2", size="abc", stack="eth:ethertype:ip"))
    ok_all &= result(
        bad1 is None and bad2 is None and parser.malformed == before + 2,
        "malformed lines are rejected and counted, not crashed on",
    )
    ok_all &= result(parser.parsed == len(CASES), f"{len(CASES)} good lines were parsed")
    return ok_all


def fmt_end(ip, port) -> str:
    return f"{ip or '-'}:{port}" if port is not None else f"{ip or '-'}"


def part_b() -> bool:
    print("\n=== PART B: real capture through the parser ===\n")
    try:
        interfaces = list_interfaces(force=True)
    except CaptureError as err:
        return result(False, f"[{err.code}] {err.message}")

    print("Interfaces:")
    for i in interfaces:
        state = {True: "UP", False: "down", None: "?"}[i["is_up"]]
        print(f"  {i['index']:>2}. {i['name']:<34} {state:<5} {', '.join(i['ipv4']) or '-'}")

    iface = resolve_interface(input("\nType the interface NAME or NUMBER to test (for example Wi-Fi): ").strip())
    if iface is None:
        print("That interface is not in the list above.")
        return False
    print(f"Using: {iface['name']}   (turn the McAfee VPN OFF for this test)")

    parser = PacketParser(iface)
    by_proto, bytes_by_proto, by_dir, by_basis = Counter(), Counter(), Counter(), Counter()
    samples = []

    def handler(text: str):
        record = parser.parse(text)
        if record is None:
            return
        by_proto[record.protocol] += 1
        bytes_by_proto[record.protocol] += record.length
        by_dir[record.direction] += 1
        by_basis[record.basis] += 1
        if len(samples) < 10 and record.src_ip:
            samples.append(record)

    try:
        capture_service.start(iface["id"], handler=handler, started_by="test-script")
    except CaptureError as err:
        return result(False, f"start: [{err.code}] {err.message}")

    print("\nCapturing for 15 seconds. Open a website and run  ping google.com  now...\n")
    for second in range(1, 16):
        time.sleep(1)
        s = capture_service.status()
        print(f"  t={second:>2}s  captured={s['packets_captured']:<6} parsed={parser.parsed:<6} "
              f"malformed={parser.malformed:<3} dropped={s['queue_dropped']}")

    final = capture_service.stop()

    print("\nProtocols seen:")
    print(f"  {'protocol':<12}{'packets':>9}{'bytes':>10}")
    for name, count in by_proto.most_common(12):
        print(f"  {name:<12}{count:>9}{bytes_by_proto[name]:>10}")
    print("\nHow sure we are:", dict(by_basis))
    print("Direction:", dict(by_dir))
    print("Local addresses used:", parser.stats()["local_addresses"])

    print("\nSample records:")
    for r in samples:
        print(f"  {r.direction:<19} {r.protocol:<8} {fmt_end(r.src_ip, r.src_port)} -> "
              f"{fmt_end(r.dst_ip, r.dst_port)}  {r.length}B  [{r.basis}] {r.stack}")
    print()

    ok_all = True
    ok_all &= result(final["packets_captured"] > 0, f"real packets were captured ({final['packets_captured']})")
    ok_all &= result(
        final["packets_captured"] == final["packets_processed"] + final["queue_dropped"],
        "captured = processed + dropped",
    )
    ok_all &= result(
        parser.parsed + parser.malformed == final["packets_processed"],
        "parsed + malformed = processed (every line was handled)",
    )
    ok_all &= result(
        parser.malformed == 0,
        "no malformed lines" + ("" if parser.malformed == 0 else f"  first bad line: {parser.first_malformed!r}"),
    )
    ok_all &= result(sum(by_dir.values()) == parser.parsed, "every packet got exactly one direction")
    ok_all &= result(bool(parser.stats()["local_addresses"]), "this computer's addresses were found")
    ok_all &= result(by_dir["incoming"] > 0 and by_dir["outgoing"] > 0, "saw both incoming and outgoing traffic")
    return ok_all


def main():
    ok_a = part_a()
    ok_b = part_b()
    print("\nALL CHECKS PASSED" if (ok_a and ok_b) else "\nSOME CHECKS FAILED, see the FAIL lines above")


if __name__ == "__main__":
    try:
        main()
    finally:
        capture_service.shutdown()