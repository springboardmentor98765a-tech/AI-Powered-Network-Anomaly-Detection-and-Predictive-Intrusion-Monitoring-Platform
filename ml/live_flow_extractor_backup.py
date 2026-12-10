
import subprocess
from pathlib import Path
from collections import defaultdict


TSHARK_PATH = Path(
    r"C:\Program Files\Wireshark\tshark.exe"
)


def capture_packets(interface="Wi-Fi", duration=10):
    """
    Capture packets using TShark fields output.
    This avoids the complicated nested JSON structure.
    """

    if not TSHARK_PATH.exists():
        raise FileNotFoundError(
            f"TShark not found: {TSHARK_PATH}"
        )

    command = [
        str(TSHARK_PATH),
        "-n",
        "-i", interface,
        "-a", f"duration:{duration}",
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=f",

        "-e", "frame.time_epoch",
        "-e", "frame.len",

        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "ipv6.src",
        "-e", "ipv6.dst",

        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
    ]

    print(f"Starting packet capture on {interface}...")
    print(f"Capture duration: {duration} seconds")

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=duration + 30,
    )

    if result.returncode != 0:
        raise RuntimeError(
            "TShark capture failed:\n"
            + result.stderr
        )

    packets = []

    for line in result.stdout.splitlines():
        fields = line.split("\t")

        # We requested 10 fields from TShark.
        if len(fields) != 10:
            continue

        (
            timestamp,
            packet_length,
            ipv4_src,
            ipv4_dst,
            ipv6_src,
            ipv6_dst,
            tcp_src,
            tcp_dst,
            udp_src,
            udp_dst,
        ) = fields

        # Select IPv4 or IPv6 addresses.
        src_ip = ipv4_src or ipv6_src
        dst_ip = ipv4_dst or ipv6_dst

        # Ignore packets without IP addresses.
        if not src_ip or not dst_ip:
            continue

        # Identify TCP, UDP, or another IP protocol.
        if tcp_src and tcp_dst:
            protocol = "TCP"
            src_port = tcp_src
            dst_port = tcp_dst

        elif udp_src and udp_dst:
            protocol = "UDP"
            src_port = udp_src
            dst_port = udp_dst

        else:
            protocol = "OTHER"
            src_port = "0"
            dst_port = "0"

        try:
            timestamp = float(timestamp)
            packet_length = int(packet_length)

        except (TypeError, ValueError):
            continue

        packets.append({
            "protocol": protocol,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "timestamp": timestamp,
            "packet_length": packet_length,
        })

    print(f"Captured packets: {len(result.stdout.splitlines())}")
    print(f"Successfully parsed IP packets: {len(packets)}")

    return packets


def get_packet_flow_key(packet):
    """
    Create a bidirectional flow key.
    Forward and reverse packets share the same key.
    """

    endpoint_a = (
        packet["src_ip"],
        packet["src_port"]
    )

    endpoint_b = (
        packet["dst_ip"],
        packet["dst_port"]
    )

    endpoints = tuple(sorted([endpoint_a, endpoint_b]))

    return (
        packet["protocol"],
        endpoints[0],
        endpoints[1]
    )


if __name__ == "__main__":

    packets = capture_packets(
        interface="Wi-Fi",
        duration=10
    )

    flows = {}

    for packet in packets:

        flow_key = get_packet_flow_key(packet)

        src_endpoint = (
            packet["src_ip"],
            packet["src_port"]
        )

        if flow_key not in flows:
            flows[flow_key] = {
                "protocol": packet["protocol"],
                "source_endpoint": src_endpoint,
                "total_packets": 0,
                "total_bytes": 0,
                "forward_packets": 0,
                "reverse_packets": 0,
                "first_timestamp": packet["timestamp"],
                "last_timestamp": packet["timestamp"],
            }

        flow = flows[flow_key]

        flow["total_packets"] += 1
        flow["total_bytes"] += packet["packet_length"]

        flow["first_timestamp"] = min(
            flow["first_timestamp"],
            packet["timestamp"]
        )

        flow["last_timestamp"] = max(
            flow["last_timestamp"],
            packet["timestamp"]
        )

        if src_endpoint == flow["source_endpoint"]:
            flow["forward_packets"] += 1
        else:
            flow["reverse_packets"] += 1

    print("\nLive network flow statistics")
    print("=" * 55)
    print("Successfully parsed packets:", len(packets))
    print("Identified flows:", len(flows))
    print("=" * 55)

    for index, (flow_key, flow) in enumerate(
        sorted(
            flows.items(),
            key=lambda item: item[1]["total_packets"],
            reverse=True
        )[:10],
        start=1
    ):

        duration = (
            flow["last_timestamp"]
            - flow["first_timestamp"]
        )

        print(f"\nFlow #{index}")
        print("Protocol:", flow["protocol"])
        print("Total packets:", flow["total_packets"])
        print("Total bytes:", flow["total_bytes"])
        print("Forward packets:", flow["forward_packets"])
        print("Reverse packets:", flow["reverse_packets"])
        print("Flow duration:", round(duration, 6), "seconds")
