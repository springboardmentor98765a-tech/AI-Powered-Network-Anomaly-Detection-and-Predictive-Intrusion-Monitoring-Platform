"""Packet Metadata Parsing and Bidirectional Flow Aggregation.

Extracts ONLY packet metadata (IPs, ports, protocol, length, timestamp, TCP flags)
and never stores packet payloads. Supports live TShark capture as well as .pcap
file analysis (via TShark or pure-Python libpcap fallback).
"""

from __future__ import annotations

import ipaddress
import statistics
import struct
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from network_sensor.interface_manager import find_tshark_binary, get_local_ip_addresses

TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "frame.len",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "_ws.col.Protocol",
]

IP_PROTO_MAP = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "ICMPv6",
}


@dataclass
class PacketMeta:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    tcp_flags: int = 0


@dataclass
class FlowAccumulator:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_ts: float
    end_ts: float
    fwd_lengths: List[int] = field(default_factory=list)
    bwd_lengths: List[int] = field(default_factory=list)
    timestamps: List[float] = field(default_factory=list)
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0

    def add_packet(self, pkt: PacketMeta) -> None:
        self.timestamps.append(pkt.timestamp)
        if pkt.timestamp < self.start_ts:
            self.start_ts = pkt.timestamp
        if pkt.timestamp > self.end_ts:
            self.end_ts = pkt.timestamp

        is_fwd = pkt.src_ip == self.src_ip and pkt.src_port == self.src_port
        if is_fwd:
            self.fwd_lengths.append(pkt.length)
        else:
            self.bwd_lengths.append(pkt.length)

        flags = pkt.tcp_flags
        if flags & 0x01:
            self.fin_count += 1
        if flags & 0x02:
            self.syn_count += 1
        if flags & 0x04:
            self.rst_count += 1
        if flags & 0x08:
            self.psh_count += 1
        if flags & 0x10:
            self.ack_count += 1
        if flags & 0x20:
            self.urg_count += 1


def _parse_tshark_line(line: str) -> Optional[PacketMeta]:
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < 5:
        return None
    while len(parts) < len(TSHARK_FIELDS):
        parts.append("")

    ts_str, src_ip, dst_ip, ip_proto, frame_len, tcp_sp, tcp_dp, udp_sp, udp_dp, tcp_flags_str, ws_proto = parts[:11]
    if not src_ip or not dst_ip:
        return None

    try:
        timestamp = float(ts_str)
        length = int(frame_len or 0)
    except ValueError:
        return None

    src_port = int(tcp_sp or udp_sp or 0) if (tcp_sp or udp_sp or "").isdigit() else 0
    dst_port = int(tcp_dp or udp_dp or 0) if (tcp_dp or udp_dp or "").isdigit() else 0

    proto = (ws_proto or IP_PROTO_MAP.get(ip_proto, ip_proto) or "OTHER").upper()
    if proto in {"TLS", "TLSV1.2", "TLSV1.3", "SSL"}:
        proto = "TCP"

    tcp_flags = 0
    if tcp_flags_str:
        try:
            tcp_flags = int(tcp_flags_str, 16) if tcp_flags_str.startswith("0x") else int(tcp_flags_str)
        except ValueError:
            tcp_flags = 0

    return PacketMeta(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        length=length,
        tcp_flags=tcp_flags,
    )


def capture_live_packets_tshark(
    interface: str,
    duration_sec: int = 10,
    max_packets: int = 500,
    bpf_filter: str = "ip",
    tshark_path: str = "",
) -> List[PacketMeta]:
    """Run a bounded TShark capture on the selected interface and return packet metadata."""
    tshark_bin = find_tshark_binary(tshark_path)
    if not tshark_bin:
        raise RuntimeError(
            "TShark binary not found. Install Wireshark/TShark or set TSHARK_PATH to enable live capture."
        )

    cmd = [
        tshark_bin,
        "-i",
        interface,
        "-a",
        f"duration:{max(1, min(duration_sec, 60))}",
        "-c",
        str(max(1, min(max_packets, 5000))),
        "-n",
        "-T",
        "fields",
        "-E",
        "separator=\t",
    ]
    if bpf_filter:
        cmd.extend(["-f", bpf_filter])
    for field_name in TSHARK_FIELDS:
        cmd.extend(["-e", field_name])

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=max(duration_sec + 15, 20),
        check=False,
    )
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError(proc.stderr.strip() or f"TShark exited with code {proc.returncode}")

    packets: List[PacketMeta] = []
    for line in proc.stdout.splitlines():
        pkt = _parse_tshark_line(line)
        if pkt is not None:
            packets.append(pkt)
    return packets


def parse_pcap_file(pcap_path: Path, tshark_path: str = "", max_packets: int = 2000) -> List[PacketMeta]:
    """Extract packet metadata from a .pcap/.pcapng file via TShark or pure-Python libpcap fallback."""
    tshark_bin = find_tshark_binary(tshark_path)
    if tshark_bin:
        cmd = [
            tshark_bin,
            "-r",
            str(pcap_path),
            "-c",
            str(max_packets),
            "-n",
            "-T",
            "fields",
            "-E",
            "separator=\t",
        ]
        for field_name in TSHARK_FIELDS:
            cmd.extend(["-e", field_name])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode == 0 or proc.stdout:
            return [
                pkt
                for line in proc.stdout.splitlines()
                if (pkt := _parse_tshark_line(line)) is not None
            ]

    # Pure-Python fallback for standard Ethernet IPv4 libpcap files (.pcap)
    return _parse_classic_pcap_bytes(pcap_path.read_bytes(), max_packets=max_packets)


def _parse_classic_pcap_bytes(raw: bytes, max_packets: int = 2000) -> List[PacketMeta]:
    """Minimal libpcap parser extracting Ethernet/IPv4/TCP/UDP/ICMP headers without payloads."""
    if len(raw) < 24:
        raise ValueError("File is too small to be a valid PCAP capture.")

    magic = raw[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(
            "Unsupported capture format without TShark installed. Provide a standard libpcap (.pcap) file or install Wireshark/TShark."
        )

    is_nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    offset = 24
    packets: List[PacketMeta] = []

    while offset + 16 <= len(raw) and len(packets) < max_packets:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        if len(frame) < 34:
            continue

        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != 0x0800:  # IPv4 only in minimal fallback
            continue

        ip_start = 14
        ver_ihl = frame[ip_start]
        ihl = (ver_ihl & 0x0F) * 4
        if len(frame) < ip_start + ihl:
            continue

        proto_num = frame[ip_start + 9]
        src_ip = str(ipaddress.IPv4Address(frame[ip_start + 12 : ip_start + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[ip_start + 16 : ip_start + 20]))
        l4_start = ip_start + ihl

        src_port = 0
        dst_port = 0
        tcp_flags = 0
        proto = IP_PROTO_MAP.get(str(proto_num), f"PROTO_{proto_num}")

        if proto_num == 6 and len(frame) >= l4_start + 14:
            src_port, dst_port = struct.unpack("!HH", frame[l4_start : l4_start + 4])
            tcp_flags = frame[l4_start + 13]
            if dst_port in (80, 8080) or src_port in (80, 8080):
                proto = "HTTP"
            else:
                proto = "TCP"
        elif proto_num == 17 and len(frame) >= l4_start + 4:
            src_port, dst_port = struct.unpack("!HH", frame[l4_start : l4_start + 4])
            proto = "DNS" if (src_port == 53 or dst_port == 53) else "UDP"

        ts = ts_sec + (ts_sub / (1e9 if is_nano else 1e6))
        packets.append(
            PacketMeta(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                length=orig_len,
                tcp_flags=tcp_flags,
            )
        )
    return packets


def aggregate_packets_to_flows(packets: List[PacketMeta]) -> Tuple[List[FlowAccumulator], Dict[str, Any]]:
    """Aggregate raw packet metadata into bidirectional 5-tuple flows and packet statistics."""
    flows_map: Dict[tuple, FlowAccumulator] = {}
    local_ips = get_local_ip_addresses()

    incoming = 0
    outgoing = 0
    protocol_counts: Dict[str, int] = defaultdict(int)

    for pkt in packets:
        protocol_counts[pkt.protocol] += 1
        if pkt.dst_ip in local_ips and pkt.src_ip not in local_ips:
            incoming += 1
        elif pkt.src_ip in local_ips and pkt.dst_ip not in local_ips:
            outgoing += 1
        else:
            outgoing += 1

        ep1 = (pkt.src_ip, pkt.src_port)
        ep2 = (pkt.dst_ip, pkt.dst_port)
        ordered = (ep1, ep2) if ep1 <= ep2 else (ep2, ep1)
        key = (ordered[0][0], ordered[0][1], ordered[1][0], ordered[1][1], pkt.protocol)

        if key not in flows_map:
            flows_map[key] = FlowAccumulator(
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                start_ts=pkt.timestamp,
                end_ts=pkt.timestamp,
            )
        flows_map[key].add_packet(pkt)

    flows = list(flows_map.values())
    active_connections = sum(
        1 for f in flows if f.protocol in {"TCP", "HTTP"} and f.fin_count == 0 and f.rst_count == 0
    )

    stats = {
        "total_packets": len(packets),
        "incoming_packets": incoming,
        "outgoing_packets": outgoing,
        "total_flows": len(flows),
        "active_connections": active_connections,
        "protocol_distribution": dict(protocol_counts),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return flows, stats
