
import subprocess
from pathlib import Path


TSHARK_PATH = Path(
    r"C:\Program Files\Wireshark\tshark.exe"
)


def capture_packet_details(interface="Wi-Fi", duration=10):

    if not TSHARK_PATH.exists():
        raise FileNotFoundError(
            f"TShark not found: {TSHARK_PATH}"
        )

    fields = [
        "frame.time_epoch",
        "frame.len",
        "ip.len",
        "ipv6.plen",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.flags",
        "tcp.hdr_len",
        "tcp.len",
        "ip.hdr_len",
        "tcp.window_size_value",
        "ip.proto",
        "ipv6.nxt",
        "udp.length",
    ]

    command = [
        str(TSHARK_PATH),
        "-n",
        "-i", interface,
        "-a", f"duration:{duration}",
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "occurrence=f",
    ]

    for field in fields:
        command.extend(["-e", field])

    print(f"Capturing packet details on {interface}...")
    print(f"Duration: {duration} seconds")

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

        values = line.split("\t")

        # Keep the expected number of fields.
        values += [""] * (len(fields) - len(values))
        values = values[:len(fields)]

        data = dict(zip(fields, values))

        timestamp = data["frame.time_epoch"]
        frame_length = data["frame.len"]

        src_ip = data["ip.src"] or data["ipv6.src"]
        dst_ip = data["ip.dst"] or data["ipv6.dst"]

        if not timestamp or not frame_length:
            continue

        if not src_ip or not dst_ip:
            continue

        try:
            timestamp = float(timestamp)
            frame_length = int(frame_length)

        except ValueError:
            continue

        # Prefer IP packet length over Ethernet frame length.
        ip_length = (
            data["ip.len"]
            or data["ipv6.plen"]
        )

        try:
            packet_length = int(ip_length)

            # IPv6 payload length excludes its 40-byte base header.
            if data["ipv6.plen"] and not data["ip.len"]:
                packet_length += 40

        except ValueError:
            packet_length = frame_length

        if data["tcp.srcport"] and data["tcp.dstport"]:
            protocol = "TCP"
            src_port = int(data["tcp.srcport"])
            dst_port = int(data["tcp.dstport"])

        elif data["udp.srcport"] and data["udp.dstport"]:
            protocol = "UDP"
            src_port = int(data["udp.srcport"])
            dst_port = int(data["udp.dstport"])

        else:
            protocol_number = (
                data["ip.proto"]
                or data["ipv6.nxt"]
                or "0"
            )

            if protocol_number == "1":
                protocol = "ICMP"
            elif protocol_number == "58":
                protocol = "ICMPv6"
            else:
                protocol = "OTHER"

            src_port = 0
            dst_port = 0

        def safe_int(value, default=0):
            try:
                return int(value)
            except (ValueError, TypeError):
                return default

        flags_text = data["tcp.flags"]

        try:
            tcp_flags = int(flags_text, 0) if flags_text else 0
        except ValueError:
            tcp_flags = 0

        packets.append({
            "timestamp": timestamp,
            "protocol": protocol,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_length": packet_length,
            "frame_length": frame_length,
            "tcp_flags": tcp_flags,
            "tcp_header_length": safe_int(data["tcp.hdr_len"]),
            "tcp_payload_length": safe_int(data["tcp.len"]),
            "ip_header_length": safe_int(data["ip.hdr_len"]),
            "tcp_window_size": safe_int(
                data["tcp.window_size_value"]
            ),
        })

    print("Captured packet lines:", len(result.stdout.splitlines()))
    print("Parsed IP packets:", len(packets))

    return packets


if __name__ == "__main__":

    packets = capture_packet_details(
        interface="Wi-Fi",
        duration=10
    )

    print("\nPacket detail sample")
    print("=" * 50)

    for packet in packets[:5]:
        print(packet)
