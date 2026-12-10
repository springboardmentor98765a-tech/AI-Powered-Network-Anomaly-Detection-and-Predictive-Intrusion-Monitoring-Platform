from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
import numpy as np
from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo
import pandas as pd
from sqlalchemy import Column, DateTime, Float, Integer, String, func
from sqlalchemy.orm import Session

from main import (
    Base,
    PredictionHistory,
    get_db,
    require_role,
)

router = APIRouter()

TSHARK_PATH = os.getenv("NETSHIELD_TSHARK_PATH", r"C:\Program Files\Wireshark\tshark.exe").strip()
WIFI_INTERFACE_NAME = os.getenv("NETSHIELD_INTERFACE_NAME", "Wi-Fi").strip()
NETSHIELD_TSHARK_INTERFACE = os.getenv("NETSHIELD_TSHARK_INTERFACE", "").strip()
CAPTURE_SECONDS = int(os.getenv("NETSHIELD_CAPTURE_SECONDS", "5") or "5")

MAX_PACKET_RECORDS = 1000
MAX_DB_INSERT_BATCH = 500

TIME_WINDOW_MINUTES: Dict[str, int] = {
    "15m": 15,
    "30m": 30,
    "1h": 60,
    "2h": 120,
}

TRACKED_PROTOCOLS = ["TCP", "UDP", "HTTP", "HTTPS", "Unknown / Unclassified"]


# ==========================================
# ORM MODEL FOR EXISTING network_packets TABLE
# ==========================================

class NetworkPacketRecord(Base):
    __tablename__ = "network_packets"
    __table_args__ = {"extend_existing": True}

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True, nullable=True)
    src_ip = Column(String(64), index=True, nullable=True)
    dst_ip = Column(String(64), index=True, nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(20), index=True, nullable=True)
    packet_size = Column(Integer, default=0, nullable=True)
    flow_duration = Column(Float, default=0.0, nullable=True)
    packets_per_sec = Column(Float, default=0.0, nullable=True)
    bytes_per_sec = Column(Float, default=0.0, nullable=True)
    traffic_category = Column(String(30), default="LIVE", nullable=True)
    attack_type = Column(String(64), nullable=True)
    anomaly_score = Column(Float, nullable=True)
    confidence = Column(Float, nullable=True)
    target_point = Column(String(100), nullable=True)
    capture_source = Column(String(50), default="tshark", nullable=True)


# ==========================================
# INTERFACE & LOCAL ADDRESS HELPERS
# ==========================================

def resolve_wifi_interface():
    """Resolve the current TShark device identifier for the named Wi-Fi adapter."""
    if NETSHIELD_TSHARK_INTERFACE:
        return NETSHIELD_TSHARK_INTERFACE

    try:
        result = subprocess.run(
            [TSHARK_PATH, "-D"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Could not list TShark interfaces: {exc}",
        )

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Unknown TShark error").strip()
        raise HTTPException(
            status_code=500,
            detail=f"Could not list TShark interfaces: {detail}",
        )

    target_name = WIFI_INTERFACE_NAME.casefold()
    for line in result.stdout.splitlines():
        match = re.match(r"^\s*\d+\.\s+(.+?)\s+\((.*?)\)\s*$", line)
        if not match:
            continue

        device_id, display_name = match.groups()
        if display_name.strip().casefold() == target_name:
            return device_id.strip()

    available = ", ".join(
        match.group(1).strip()
        for line in result.stdout.splitlines()
        if (match := re.match(r"^\s*\d+\.\s+.+?\s+\((.*?)\)\s*$", line))
    )
    raise HTTPException(
        status_code=503,
        detail=(
            f"Network interface '{WIFI_INTERFACE_NAME}' was not found. "
            f"Available interfaces: {available or 'none detected'}. "
            "Connect the Wi-Fi adapter or set NETSHIELD_INTERFACE_NAME "
            "to the exact adapter name."
        ),
    )


def get_local_addresses_for_interface():
    """Return preferred local IP addresses assigned to the selected Wi-Fi adapter."""
    script = (
        f"$a = '{WIFI_INTERFACE_NAME.replace(chr(39), chr(39) * 2)}'; "
        "Get-NetIPAddress -InterfaceAlias $a -AddressState Preferred "
        "| Where-Object { $_.IPAddress -notlike '169.254*' "
        "-and $_.IPAddress -notlike 'fe80:*' } "
        "| Select-Object -ExpandProperty IPAddress"
    )
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if result.returncode == 0:
            return {
                line.strip()
                for line in result.stdout.splitlines()
                if line.strip()
            }
    except (OSError, subprocess.TimeoutExpired):
        pass

    return set()


# ==========================================
# PROTOCOL FILTERS & NORMALIZATION
# ==========================================

PROTOCOL_FILTERS = {
    "tcp": "tcp",
    "udp": "udp",
    "dns": "dns",
    "http": "http",
    "http/2": "http2",
    "https": "(tls or tcp.port == 443)",
    "tls": "tls",
    "arp": "arp",
    "icmp": "icmp",
    "icmpv6": "icmpv6",
    "ipv4": "ip",
    "ipv6": "ipv6",
    "bittorrent": "bittorrent",
    "ssh": "ssh",
    "dhcp": "dhcp",
    "ntp": "ntp",
}


def normalize_protocol(protocol_stack: Optional[str], dst_port: Optional[int] = None) -> str:
    """Convert TShark protocol stacks into readable protocol names."""
    if protocol_stack:
        protocols = [
            item.strip().lower()
            for item in protocol_stack.split(":")
            if item.strip()
        ]
        protocol_names = {
            "dns": "DNS",
            "mdns": "mDNS",
            "llmnr": "LLMNR",
            "http": "HTTP",
            "http2": "HTTP/2",
            "tls": "HTTPS",
            "ssl": "HTTPS",
            "quic": "HTTPS",
            "dhcp": "DHCP",
            "dhcpv6": "DHCPv6",
            "ntp": "NTP",
            "ftp": "FTP",
            "ftp-data": "FTP",
            "ssh": "SSH",
            "smtp": "SMTP",
            "imap": "IMAP",
            "pop": "POP3",
            "smb": "SMB",
            "snmp": "SNMP",
            "mqtt": "MQTT",
            "bittorrent": "BitTorrent",
        }
        for item in reversed(protocols):
            if item in protocol_names:
                return protocol_names[item]
        if "tcp" in protocols:
            return "HTTPS" if dst_port == 443 else ("HTTP" if dst_port == 80 else "TCP")
        if "udp" in protocols:
            return "UDP"
        if "icmpv6" in protocols:
            return "ICMPv6"
        if "icmp" in protocols:
            return "ICMP"
        if "arp" in protocols:
            return "ARP"
        if "ipv6" in protocols:
            return "IPv6"
        if "ip" in protocols:
            return "IPv4"
        if protocols:
            return protocols[-1].upper()

    if dst_port == 443:
        return "HTTPS"
    if dst_port == 80:
        return "HTTP"
    return "Unknown"


def _bucket_tracked_protocol(raw_proto: Optional[str], dst_port: Optional[int] = None) -> str:
    upper = (raw_proto or "").strip().upper()
    if upper in ("HTTPS", "TLS", "SSL", "QUIC") or dst_port == 443:
        return "HTTPS"
    if upper in ("HTTP", "HTTP/2") or dst_port == 80:
        return "HTTP"
    if upper == "TCP":
        return "TCP"
    if upper == "UDP":
        return "UDP"
    return "Unknown / Unclassified"


def first_field_value(value: Any) -> Optional[str]:
    """Return the first value from a potentially comma-separated TShark field."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text.split(",")[0].strip() or None


def parse_port(value: Any) -> Optional[int]:
    """Convert a TShark port field into an integer safely."""
    cleaned = first_field_value(value)
    if cleaned is None:
        return None
    try:
        port_value = int(cleaned)
        if 1 <= port_value <= 65535:
            return port_value
    except (ValueError, TypeError):
        pass
    return None


def telemetry_value(value: Optional[float], digits: int = 3) -> Optional[float]:
    """Round telemetry values without modifying unavailable values."""
    return round(value, digits) if value is not None else None


def _persist_packets_to_db(db: Session, packet_rows: List[Dict[str, Any]]) -> int:
    """Persist captured packet metadata into network_packets safely."""
    if not packet_rows:
        return 0
    to_insert: List[NetworkPacketRecord] = []
    for pkt in packet_rows[:MAX_DB_INSERT_BATCH]:
        epoch_val = pkt.get("timestamp")
        try:
            pkt_dt = (
                datetime.fromtimestamp(float(epoch_val), tz=timezone.utc)
                if epoch_val is not None
                else datetime.now(timezone.utc)
            )
        except (ValueError, TypeError, OSError):
            pkt_dt = datetime.now(timezone.utc)

        size_val = int(pkt.get("packet_size", 0) or 0)
        duration_val = float(max(CAPTURE_SECONDS, 1))
        pps_val = round(len(packet_rows) / duration_val, 3)
        bps_val = round(size_val / duration_val, 3)
        dst_port_val = pkt.get("destination_port")
        target_pt = (
            f"{pkt.get('destination_ip')}:{dst_port_val}"
            if pkt.get("destination_ip") and dst_port_val
            else (pkt.get("destination_ip") or "Unknown")
        )

        to_insert.append(
            NetworkPacketRecord(
                timestamp=pkt_dt,
                src_ip=pkt.get("source_ip"),
                dst_ip=pkt.get("destination_ip"),
                src_port=pkt.get("source_port"),
                dst_port=dst_port_val,
                protocol=(pkt.get("protocol") or "Unknown")[:20],
                packet_size=size_val,
                flow_duration=duration_val,
                packets_per_sec=pps_val,
                bytes_per_sec=bps_val,
                traffic_category="LIVE_CAPTURE",
                attack_type=None,
                anomaly_score=None,
                confidence=None,
                target_point=target_pt[:100],
                capture_source="tshark_live",
            )
        )

    try:
        db.add_all(to_insert)
        db.commit()
        return len(to_insert)
    except Exception as exc:
        db.rollback()
        print(f"Network packet persistence warning: {exc}")
        return 0


def _compute_protocol_metrics(
    proto_packet_counts: Counter,
    proto_byte_counts: Counter,
    total_packets: int,
    total_bytes: int,
) -> List[Dict[str, Any]]:
    metrics: List[Dict[str, Any]] = []
    for proto_name in TRACKED_PROTOCOLS:
        p_cnt = int(proto_packet_counts.get(proto_name, 0))
        b_cnt = int(proto_byte_counts.get(proto_name, 0))
        pct_share = round((p_cnt / total_packets) * 100.0, 2) if total_packets > 0 else 0.0
        byte_share = round((b_cnt / total_bytes) * 100.0, 2) if total_bytes > 0 else 0.0
        megabits = round((b_cnt * 8.0) / 1_000_000.0, 4)
        metrics.append(
            {
                "protocol": proto_name,
                "packet_count": p_cnt,
                "total_bytes": b_cnt,
                "percentage_share": pct_share,
                "byte_percentage_share": byte_share,
                "megabits": megabits,
            }
        )
    return metrics


# ==========================================
# LIVE NETWORK MONITORING
# ==========================================

@router.get("/api/monitoring/live")
def live_network_monitor(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator"])
    ),
    db: Session = Depends(get_db),
    ip: str | None = Query(
        default=None,
        description="Filter traffic by IPv4 or IPv6 address",
    ),
    protocol: str | None = Query(
        default=None,
        description="Filter by TCP, UDP, DNS, HTTP, TLS, etc.",
    ),
    port: int | None = Query(
        default=None,
        ge=1,
        le=65535,
        description="Filter by TCP or UDP port",
    ),
    persist: bool = Query(
        default=True,
        description="Persist captured packet metadata to PostgreSQL network_packets",
    ),
):
    tshark = Path(TSHARK_PATH)

    if not tshark.exists():
        raise HTTPException(
            status_code=500,
            detail="TShark executable was not found.",
        )

    display_filters: List[str] = []

    if ip:
        try:
            address = ipaddress.ip_address(ip.strip())
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Please provide a valid IPv4 or IPv6 address.",
            )

        if address.version == 4:
            display_filters.append(f"ip.addr == {address}")
        else:
            display_filters.append(f"ipv6.addr == {address}")

    if protocol:
        protocol_key = protocol.strip().lower()
        if protocol_key not in PROTOCOL_FILTERS:
            supported = ", ".join(PROTOCOL_FILTERS.keys())
            raise HTTPException(
                status_code=400,
                detail=(
                    "Unsupported protocol. "
                    f"Supported values: {supported}"
                ),
            )
        display_filters.append(PROTOCOL_FILTERS[protocol_key])

    if port is not None:
        display_filters.append(f"(tcp.port == {port} or udp.port == {port})")

    tshark_interface = resolve_wifi_interface()
    local_addresses = get_local_addresses_for_interface()

    command = [
        str(tshark),
        "-n",
        "-i", tshark_interface,
        "-a", f"duration:{CAPTURE_SECONDS}",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-e", "frame.number",
        "-e", "frame.len",
        "-e", "frame.protocols",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "ipv6.src",
        "-e", "ipv6.dst",
        "-e", "frame.time_relative",
        "-e", "tcp.analysis.retransmission",
        "-e", "tcp.analysis.fast_retransmission",
        "-e", "tcp.analysis.duplicate_ack",
        "-e", "frame.time_epoch",
        "-e", "tcp.flags.syn",
        "-e", "tcp.flags.ack",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "tcp.len",
        "-e", "udp.length",
        "-e", "dns.flags.response",
        "-e", "dns.qry.name",
        "-e", "tls.handshake.type",
        "-e", "tcp.window_size_value",
    ]

    if display_filters:
        command.extend([
            "-Y",
            " and ".join(display_filters),
        ])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=max(12, CAPTURE_SECONDS + 7),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(
            status_code=504,
            detail="Packet capture timed out.",
        )
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Unable to execute TShark.",
        )

    if result.returncode != 0:
        raise HTTPException(
            status_code=500,
            detail=(
                "TShark capture failed. "
                "Check capture permissions and interface configuration."
            ),
        )

    reader = csv.DictReader(io.StringIO(result.stdout))

    packet_count = 0
    total_bytes = 0

    traffic_packets_by_second: Counter = Counter()
    traffic_bytes_by_second: Counter = Counter()

    protocol_counts: Counter = Counter()
    protocol_bytes: Counter = Counter()
    tracked_proto_counts: Counter = Counter()
    tracked_proto_bytes: Counter = Counter()

    source_counts: Counter = Counter()
    destination_counts: Counter = Counter()

    captured_packets: List[Dict[str, Any]] = []

    incoming_packets = 0
    outgoing_packets = 0

    tcp_retransmissions = 0
    tcp_fast_retransmissions = 0
    tcp_duplicate_acks = 0

    packet_timestamps: List[float] = []

    tcp_syn_count = 0
    tcp_syn_ack_count = 0
    tcp_ack_count = 0

    dns_query_count = 0
    dns_query_times: List[float] = []

    observed_ports: Counter = Counter()
    payload_sizes: List[float] = []
    tcp_window_sizes: List[float] = []

    tls_handshake_count = 0

    for row in reader:
        packet_count += 1

        try:
            packet_size = int(row.get("frame.len") or 0)
        except (ValueError, TypeError):
            packet_size = 0

        total_bytes += packet_size

        relative_time = row.get("frame.time_relative", "").strip()
        try:
            second = int(float(relative_time))
        except (ValueError, TypeError):
            second = 0

        second = max(0, min(second, max(CAPTURE_SECONDS - 1, 0)))
        traffic_packets_by_second[second] += 1
        traffic_bytes_by_second[second] += packet_size

        if row.get("tcp.analysis.retransmission", "").strip():
            tcp_retransmissions += 1
        if row.get("tcp.analysis.fast_retransmission", "").strip():
            tcp_fast_retransmissions += 1
        if row.get("tcp.analysis.duplicate_ack", "").strip():
            tcp_duplicate_acks += 1

        try:
            timestamp = float(row.get("frame.time_epoch") or "")
            packet_timestamps.append(timestamp)
        except (ValueError, TypeError):
            timestamp = None

        syn = row.get("tcp.flags.syn", "").strip()
        ack = row.get("tcp.flags.ack", "").strip()

        if syn == "1":
            if ack == "1":
                tcp_syn_ack_count += 1
            else:
                tcp_syn_count += 1
        elif ack == "1":
            tcp_ack_count += 1

        for field in ("tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport"):
            value = first_field_value(row.get(field, ""))
            if value and value.isdigit():
                observed_ports[int(value)] += 1

        tcp_payload = row.get("tcp.len", "").strip()
        if tcp_payload:
            try:
                payload_sizes.append(float(tcp_payload))
            except ValueError:
                pass

        udp_length = row.get("udp.length", "").strip()
        if udp_length:
            try:
                udp_payload = max(0, float(udp_length) - 8)
                payload_sizes.append(udp_payload)
            except ValueError:
                pass

        dns_name = row.get("dns.qry.name", "").strip()
        dns_response = row.get("dns.flags.response", "").strip()
        if dns_name and dns_response == "0":
            dns_query_count += 1
            if timestamp is not None:
                dns_query_times.append(timestamp)

        window_value = row.get("tcp.window_size_value", "").strip()
        if window_value:
            try:
                tcp_window_sizes.append(float(window_value))
            except ValueError:
                pass

        handshake_type = row.get("tls.handshake.type", "").strip()
        if handshake_type:
            tls_handshake_count += 1

        source_port_value = parse_port(
            row.get("tcp.srcport", "") or row.get("udp.srcport", "")
        )
        destination_port_value = parse_port(
            row.get("tcp.dstport", "") or row.get("udp.dstport", "")
        )

        protocol_stack = row.get("frame.protocols") or ""
        protocol_name = normalize_protocol(protocol_stack, destination_port_value)
        protocol_counts[protocol_name] += 1
        protocol_bytes[protocol_name] += packet_size

        tracked_bucket = _bucket_tracked_protocol(protocol_name, destination_port_value)
        tracked_proto_counts[tracked_bucket] += 1
        tracked_proto_bytes[tracked_bucket] += packet_size

        source_ip = row.get("ip.src") or row.get("ipv6.src") or ""
        destination_ip = row.get("ip.dst") or row.get("ipv6.dst") or ""

        source_addresses = [
            address.strip()
            for address in source_ip.split(",")
            if address.strip()
        ]
        destination_addresses = [
            address.strip()
            for address in destination_ip.split(",")
            if address.strip()
        ]

        for address in source_addresses:
            source_counts[address] += 1
        for address in destination_addresses:
            destination_counts[address] += 1

        if len(captured_packets) < MAX_PACKET_RECORDS:
            captured_packets.append({
                "packet_number": row.get("frame.number"),
                "timestamp": timestamp,
                "source_ip": source_addresses[0] if source_addresses else None,
                "destination_ip": destination_addresses[0] if destination_addresses else None,
                "protocol": protocol_name,
                "source_port": source_port_value,
                "destination_port": destination_port_value,
                "packet_size": packet_size,
            })

        if local_addresses.intersection(source_addresses):
            outgoing_packets += 1
        elif local_addresses.intersection(destination_addresses):
            incoming_packets += 1

    persisted_count = _persist_packets_to_db(db, captured_packets) if persist else 0

    syn_asymmetry = (
        tcp_syn_count / tcp_syn_ack_count
        if tcp_syn_ack_count > 0
        else None
    )
    dns_query_rate = dns_query_count / max(CAPTURE_SECONDS, 1)

    total_port_observations = sum(observed_ports.values())
    if total_port_observations > 0:
        port_entropy = -sum(
            (count / total_port_observations) * math.log2(count / total_port_observations)
            for count in observed_ports.values()
        )
    else:
        port_entropy = None

    payload_variance = (
        statistics.pvariance(payload_sizes)
        if len(payload_sizes) >= 2
        else None
    )

    packet_timestamps.sort()
    inter_arrival_times = [
        (packet_timestamps[i] - packet_timestamps[i - 1]) * 1000
        for i in range(1, len(packet_timestamps))
    ]
    average_iat = statistics.mean(inter_arrival_times) if inter_arrival_times else None
    iat_variation = (
        statistics.pstdev(inter_arrival_times)
        if len(inter_arrival_times) >= 2
        else None
    )
    tls_resumption_rate = None
    average_tcp_window = (
        statistics.mean(tcp_window_sizes)
        if tcp_window_sizes
        else None
    )

    telemetry = [
        {
            "feature": "TCP SYN-to-ACK Asymmetry",
            "protocol_layer": "Transport Layer (L4)",
            "observed_value": telemetry_value(syn_asymmetry),
            "unit": "ratio",
        },
        {
            "feature": "DNS Query Burst Frequency",
            "protocol_layer": "Application Layer",
            "observed_value": telemetry_value(dns_query_rate),
            "unit": "queries/second",
        },
        {
            "feature": "Shannon Port Entropy",
            "protocol_layer": "Transport Layer",
            "observed_value": telemetry_value(port_entropy),
            "unit": "bits",
        },
        {
            "feature": "Payload Byte Variance",
            "protocol_layer": "Application Layer",
            "observed_value": telemetry_value(payload_variance),
            "unit": "bytes squared",
        },
        {
            "feature": "Packet Inter Arrival Time",
            "protocol_layer": "Network/Transport Layer",
            "observed_value": telemetry_value(average_iat),
            "unit": "milliseconds",
        },
        {
            "feature": "Flow Connection Jitter",
            "protocol_layer": "Transport Layer",
            "observed_value": telemetry_value(iat_variation),
            "unit": "milliseconds (capture-wide proxy)",
        },
        {
            "feature": "TLS Handshake Resumption Rate",
            "protocol_layer": "Cryptographic Session",
            "observed_value": tls_resumption_rate,
            "unit": "percent",
        },
        {
            "feature": "TCP Window Size",
            "protocol_layer": "Transport Layer",
            "observed_value": telemetry_value(average_tcp_window),
            "unit": "bytes",
        },
    ]

    for item in telemetry:
        item["baseline"] = None
        item["z_score"] = None
        item["volatility"] = "Not established"
        item["behavioral_status"] = (
            "Awaiting baseline"
            if item["observed_value"] is not None
            else "Insufficient packet data"
        )

    return {
        "status": "success",
        "capture_interface": WIFI_INTERFACE_NAME,
        "capture_interface_id": tshark_interface,
        "capture_duration_seconds": CAPTURE_SECONDS,
        "persisted_to_db": persisted_count,
        "filters": {
            "ip": ip,
            "protocol": protocol,
            "port": port,
        },
        "total_packets": packet_count,
        "total_bytes": total_bytes,
        "captured_packets": captured_packets,
        "captured_packets_returned": len(captured_packets),
        "packet_records_limit": MAX_PACKET_RECORDS,
        "traffic_over_time": [
            {
                "second": second,
                "packets": traffic_packets_by_second[second],
                "bytes": traffic_bytes_by_second[second],
            }
            for second in range(CAPTURE_SECONDS)
        ],
        "incoming_packets": incoming_packets,
        "outgoing_packets": outgoing_packets,
        "network_quality": {
            "tcp_retransmissions": tcp_retransmissions,
            "tcp_fast_retransmissions": tcp_fast_retransmissions,
            "tcp_duplicate_acks": tcp_duplicate_acks,
        },
        "protocol_counts": dict(protocol_counts.most_common()),
        "protocol_bytes": dict(protocol_bytes.most_common()),
        "protocol_analysis": _compute_protocol_metrics(
            tracked_proto_counts,
            tracked_proto_bytes,
            packet_count,
            total_bytes,
        ),
        "top_source_ips": [
            {"ip": address, "packets": count}
            for address, count in source_counts.most_common(5)
        ],
        "top_destination_ips": [
            {"ip": address, "packets": count}
            for address, count in destination_counts.most_common(5)
        ],
        "anomaly_telemetry": {
            "capture_sample_count": packet_count,
            "capture_duration_seconds": CAPTURE_SECONDS,
            "metrics": telemetry,
            "baseline_ready": False,
            "tls_handshake_observations": tls_handshake_count,
            "note": (
                "Observed metrics are calculated from this capture. "
                "Statistical baselines and Z-scores are not yet available. "
                "TLS resumption requires additional session metadata."
            ),
        },
        "note": (
            "Packet metadata only; packet contents are not returned."
        ),
    }


# ==========================================
# MODULE 2: TRAFFIC SUMMARY & PROTOCOL ANALYSIS
# ==========================================

@router.get("/api/monitoring/traffic-summary")
def get_traffic_summary(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator", "Team Lead"])
    ),
    db: Session = Depends(get_db),
    window: str = Query(
        default="1h",
        description="Time window: 15m, 30m, 1h, or 2h",
    ),
    client_scope: str = Query(
        default="all",
        description="Client scope: all or single",
    ),
    client_ip: str | None = Query(
        default=None,
        description="Client IP when client_scope=single",
    ),
):
    window_key = (window or "1h").strip().lower()
    if window_key not in TIME_WINDOW_MINUTES:
        raise HTTPException(
            status_code=400,
            detail="Invalid window. Allowed values: 15m, 30m, 1h, 2h",
        )

    scope_key = (client_scope or "all").strip().lower()
    if scope_key not in ("all", "single"):
        raise HTTPException(
            status_code=400,
            detail="Invalid client_scope. Allowed values: all, single",
        )

    cleaned_client_ip = (client_ip or "").strip() or None
    if scope_key == "single":
        if not cleaned_client_ip:
            raise HTTPException(
                status_code=400,
                detail="client_ip is required when client_scope is 'single'.",
            )
        try:
            ipaddress.ip_address(cleaned_client_ip)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="Please provide a valid client IPv4 or IPv6 address.",
            )

    cutoff_dt = datetime.now(timezone.utc) - timedelta(minutes=TIME_WINDOW_MINUTES[window_key])
    local_ips = get_local_addresses_for_interface()

    query = db.query(NetworkPacketRecord).filter(
        NetworkPacketRecord.timestamp >= cutoff_dt
    )
    if scope_key == "single" and cleaned_client_ip:
        query = query.filter(
            (NetworkPacketRecord.src_ip == cleaned_client_ip)
            | (NetworkPacketRecord.dst_ip == cleaned_client_ip)
        )

    rows = query.order_by(NetworkPacketRecord.timestamp.asc(), NetworkPacketRecord.id.asc()).all()

    total_packets = len(rows)
    total_bytes = sum(int(r.packet_size or 0) for r in rows)
    total_megabits = round((total_bytes * 8.0) / 1_000_000.0, 4)

    src_counter: Counter = Counter()
    dst_counter: Counter = Counter()
    client_counter: Counter = Counter()
    server_counter: Counter = Counter()
    tracked_pkt_counts: Counter = Counter()
    tracked_byte_counts: Counter = Counter()
    throughput_buckets: Dict[str, Dict[str, int]] = {}

    incoming_count = 0
    outgoing_count = 0
    active_ips = set()

    for r in rows:
        src = (r.src_ip or "").strip()
        dst = (r.dst_ip or "").strip()
        pkt_bytes = int(r.packet_size or 0)
        dst_p = r.dst_port

        if src:
            active_ips.add(src)
            src_counter[src] += 1
        if dst:
            active_ips.add(dst)
            dst_counter[dst] += 1

        if local_ips and src in local_ips:
            outgoing_count += 1
            if src:
                client_counter[src] += 1
            if dst:
                server_counter[dst] += 1
        elif local_ips and dst in local_ips:
            incoming_count += 1
            if src:
                client_counter[src] += 1
            if dst:
                server_counter[dst] += 1
        else:
            if src:
                client_counter[src] += 1
            if dst:
                server_counter[dst] += 1

        bucket_name = _bucket_tracked_protocol(r.protocol, dst_p)
        tracked_pkt_counts[bucket_name] += 1
        tracked_byte_counts[bucket_name] += pkt_bytes

        ts_obj = r.timestamp or datetime.now(timezone.utc)
        if ts_obj.tzinfo is None:
            ts_obj = ts_obj.replace(tzinfo=timezone.utc)
        minute_key = ts_obj.replace(second=0, microsecond=0).strftime("%H:%M")
        if minute_key not in throughput_buckets:
            throughput_buckets[minute_key] = {"packets": 0, "bytes": 0}
        throughput_buckets[minute_key]["packets"] += 1
        throughput_buckets[minute_key]["bytes"] += pkt_bytes

    throughput_history = [
        {
            "bucket": k,
            "packets": v["packets"],
            "bytes": v["bytes"],
            "megabits": round((v["bytes"] * 8.0) / 1_000_000.0, 4),
        }
        for k, v in sorted(throughput_buckets.items())
    ]

    return {
        "status": "success",
        "window": window_key,
        "client_scope": scope_key,
        "client_ip": cleaned_client_ip,
        "refresh_interval_seconds": 60,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "total_megabits": total_megabits,
        "active_ips_count": len(active_ips),
        "active_source_ips": len(src_counter),
        "active_destination_ips": len(dst_counter),
        "incoming_packets": incoming_count,
        "outgoing_packets": outgoing_count,
        "top_clients": [
            {"ip": ip_addr, "packets": cnt}
            for ip_addr, cnt in client_counter.most_common(5)
        ],
        "top_servers": [
            {"ip": ip_addr, "packets": cnt}
            for ip_addr, cnt in server_counter.most_common(5)
        ],
        "protocol_analysis": _compute_protocol_metrics(
            tracked_pkt_counts,
            tracked_byte_counts,
            total_packets,
            total_bytes,
        ),
        "throughput_history": throughput_history,
        "note": (
            "Protocol classification uses packet metadata and ports; "
            "encrypted payloads are never decrypted or inspected as application content."
        ),
    }


# ==========================================
# MODULE 2: STATIC CIC-IDS DATASET SUMMARY
# ==========================================

@router.get("/api/monitoring/cicids-summary")
def get_cicids_summary(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator", "Team Lead"])
    ),
):
    dataset_dir = Path(__file__).resolve().parent.parent / "datasets" / "CIC-IDS2017" / "MachineLearningCVE"
    if not dataset_dir.exists():
        return {
            "status": "unavailable",
            "dataset_dir": str(dataset_dir),
            "message": "CIC-IDS2017 directory not found; live capture remains separate from static dataset training.",
            "files": [],
        }

    csv_files = sorted(dataset_dir.glob("*.csv"))
    file_summaries: List[Dict[str, Any]] = []

    for csv_path in csv_files:
        try:
            df = pd.read_csv(csv_path, low_memory=False)
            df.columns = [c.strip() for c in df.columns]
            row_count = int(len(df))
            dup_count = int(df.duplicated().sum())
            missing_cells = int(df.isna().sum().sum())

            numeric_cols = df.select_dtypes(include=[np.number]).columns
            inf_cells = 0
            if len(numeric_cols) > 0:
                arr = df[numeric_cols].to_numpy(dtype=float)
                inf_cells = int(np.isinf(arr).sum())

            label_col = "Label" if "Label" in df.columns else None
            label_counts = (
                df[label_col].astype(str).str.strip().value_counts().head(5).to_dict()
                if label_col
                else {}
            )

            file_summaries.append({
                "file_name": csv_path.name,
                "rows": row_count,
                "columns": int(len(df.columns)),
                "duplicate_rows": dup_count,
                "missing_cells": missing_cells,
                "infinite_values": inf_cells,
                "top_labels": label_counts,
            })
        except Exception as exc:
            file_summaries.append({
                "file_name": csv_path.name,
                "error": str(exc),
            })

    return {
        "status": "success",
        "dataset_dir": str(dataset_dir),
        "total_files": len(file_summaries),
        "separation_policy": (
            "Static CIC-IDS2017 dataset inspection/training is isolated from live TShark packet capture."
        ),
        "files": file_summaries,
    }


# ==========================================
# EXCEL NETWORK REPORT EXPORT
# ==========================================

@router.post("/api/monitoring/export-excel")
def export_network_excel(
    report_data: dict = Body(...),
    current_user=Depends(
        require_role(["Security Analyst", "Administrator"])
    ),
):
    workbook = Workbook()

    dark_fill = PatternFill(fill_type="solid", fgColor="111827")
    white_font = Font(bold=True, color="FFFFFF")
    title_font = Font(bold=True, color="FFFFFF", size=16)
    normal_font = Font(name="Arial", size=10)

    overview = workbook.active
    overview.title = "Overview"

    overview.append(["NetShield AI - Network Security Report"])
    overview.merge_cells("A1:B1")
    overview["A1"].fill = dark_fill
    overview["A1"].font = title_font
    overview["A1"].alignment = Alignment(horizontal="center")

    overview_data = [
        ["Report Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Capture Interface", report_data.get("capture_interface", "N/A")],
        ["Capture Duration (Seconds)", report_data.get("capture_duration_seconds", 0)],
        ["Total Packets", report_data.get("total_packets", 0)],
        ["Total Traffic (Bytes)", report_data.get("total_bytes", 0)],
        ["Incoming Packets", report_data.get("incoming_packets", 0)],
        ["Outgoing Packets", report_data.get("outgoing_packets", 0)],
    ]

    for row in overview_data:
        overview.append(row)

    for row in overview.iter_rows(min_row=2, max_col=1):
        row[0].font = Font(bold=True, color="1D4ED8")

    protocol_sheet = workbook.create_sheet("Protocol Analysis")
    protocol_sheet.append(["Protocol", "Packets", "Percentage", "Traffic (Bytes)"])

    protocol_counts = report_data.get("protocol_counts") or {}
    protocol_bytes = report_data.get("protocol_bytes") or {}
    total_packets = int(report_data.get("total_packets", 0) or 0)

    for protocol, count in protocol_counts.items():
        count = int(count or 0)
        percentage = count / total_packets * 100 if total_packets else 0
        protocol_sheet.append([
            protocol,
            count,
            percentage,
            int(protocol_bytes.get(protocol, 0) or 0),
        ])

    protocol_sheet.append([
        "Total",
        total_packets,
        100 if total_packets else 0,
        int(report_data.get("total_bytes", 0) or 0),
    ])

    if protocol_sheet.max_row >= 2:
        protocol_table = Table(
            displayName="ProtocolAnalysisTable",
            ref=f"A1:D{protocol_sheet.max_row}",
        )
        protocol_table.tableStyleInfo = TableStyleInfo(
            name="TableStyleMedium2",
            showFirstColumn=False,
            showLastColumn=False,
            showRowStripes=True,
            showColumnStripes=False,
        )
        protocol_sheet.add_table(protocol_table)

    if protocol_sheet.max_row >= 3:
        chart = BarChart()
        chart.type = "bar"
        chart.style = 10
        chart.title = "Packets by Protocol"
        chart.x_axis.title = "Packet Count"
        chart.y_axis.title = "Protocol"

        data = Reference(
            protocol_sheet,
            min_col=2,
            min_row=1,
            max_row=protocol_sheet.max_row - 1,
        )
        categories = Reference(
            protocol_sheet,
            min_col=1,
            min_row=2,
            max_row=protocol_sheet.max_row - 1,
        )
        chart.add_data(data, titles_from_data=True)
        chart.set_categories(categories)
        chart.height = 8
        chart.width = 16
        protocol_sheet.add_chart(chart, "F2")

    source_sheet = workbook.create_sheet("Top Source IPs")
    source_sheet.append(["IP Address", "Packets"])
    for item in report_data.get("top_source_ips") or []:
        source_sheet.append([
            item.get("ip", "Unknown"),
            int(item.get("packets", 0) or 0),
        ])

    destination_sheet = workbook.create_sheet("Top Destination IPs")
    destination_sheet.append(["IP Address", "Packets"])
    for item in report_data.get("top_destination_ips") or []:
        destination_sheet.append([
            item.get("ip", "Unknown"),
            int(item.get("packets", 0) or 0),
        ])

    for sheet in workbook.worksheets:
        sheet.freeze_panes = "A2"
        sheet.sheet_view.showGridLines = False

        for cell in sheet[1]:
            cell.fill = dark_fill
            cell.font = white_font
            cell.alignment = Alignment(horizontal="center", vertical="center")

        sheet.row_dimensions[1].height = 28

        for row in sheet.iter_rows():
            for cell in row:
                if cell.value is not None and cell.row > 1:
                    cell.font = normal_font
                    cell.alignment = Alignment(vertical="center")

        for column_cells in sheet.columns:
            column_letter = get_column_letter(column_cells[0].column)
            if column_letter == "F":
                continue
            max_length = max(
                (len(str(cell.value)) for cell in column_cells if cell.value is not None),
                default=10,
            )
            sheet.column_dimensions[column_letter].width = min(max_length + 4, 40)

    for row in range(2, protocol_sheet.max_row + 1):
        protocol_sheet.cell(row=row, column=3).number_format = '0.00"%"'

    for sheet, table_name in [
        (source_sheet, "TopSourceIPsTable"),
        (destination_sheet, "TopDestinationIPsTable"),
    ]:
        if sheet.max_row >= 2:
            ip_table = Table(
                displayName=table_name,
                ref=f"A1:B{sheet.max_row}",
            )
            ip_table.tableStyleInfo = TableStyleInfo(
                name="TableStyleMedium2",
                showFirstColumn=False,
                showLastColumn=False,
                showRowStripes=True,
                showColumnStripes=False,
            )
            sheet.add_table(ip_table)

    expected_sheets = [
        "Overview",
        "Protocol Analysis",
        "Top Source IPs",
        "Top Destination IPs",
    ]
    if workbook.sheetnames != expected_sheets:
        raise HTTPException(
            status_code=500,
            detail=f"Excel worksheet creation failed: {workbook.sheetnames}",
        )

    excel_file = io.BytesIO()
    workbook.save(excel_file)
    excel_file.seek(0)

    return StreamingResponse(
        excel_file,
        media_type=(
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet"
        ),
        headers={
            "Content-Disposition": 'attachment; filename="NetShield_Network_Report.xlsx"'
        },
    )


# ==========================================
# AI FLOW PREDICTIONS
# ==========================================

@router.get("/api/monitoring/ai-predictions")
def live_ai_predictions(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator"])
    ),
    db: Session = Depends(get_db),
):
    ml_directory = Path(__file__).resolve().parent.parent / "ml"

    if str(ml_directory) not in sys.path:
        sys.path.insert(0, str(ml_directory))

    try:
        predictor_path = ml_directory / "live_flow_predictor.py"
        spec = importlib.util.spec_from_file_location("live_flow_predictor", predictor_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Could not load predictor module at {predictor_path}")
        predictor_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(predictor_module)
        run_live_flow_predictions = predictor_module.run_live_flow_predictions

        tshark_interface = resolve_wifi_interface()
        result = run_live_flow_predictions(
            interface=tshark_interface,
            duration=CAPTURE_SECONDS,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"AI flow prediction failed: {str(exc)}",
        )

    history_rows = []

    for flow in result.get("predictions", []):
        prediction = flow.get("prediction", {})

        if not prediction.get("predicted_category"):
            continue

        history_rows.append(
            PredictionHistory(
                user_id=current_user.id,
                protocol=flow.get("protocol"),
                source_ip=flow.get("source_ip"),
                destination_ip=flow.get("destination_ip"),
                packet_count=int(flow.get("packet_count", 0) or 0),
                predicted_category=str(prediction["predicted_category"]),
                category_probability=float(prediction.get("category_probability", 0) or 0),
                attack_probability=float(prediction.get("attack_probability", 0) or 0),
                risk_score=float(prediction.get("preliminary_risk_score", 0) or 0),
                class_probabilities=json.dumps(prediction.get("class_probabilities", {})),
            )
        )

    history_saved = 0
    history_warning = None

    try:
        if history_rows:
            db.add_all(history_rows)
            db.commit()
            history_saved = len(history_rows)
    except Exception as exc:
        db.rollback()
        history_warning = str(exc)

    return {
        "status": "success",
        "module": "AI Flow Predictions",
        "capture_interface": WIFI_INTERFACE_NAME,
        "capture_interface_id": tshark_interface,
        "capture_duration_seconds": CAPTURE_SECONDS,
        "history_saved": history_saved,
        "history_warning": history_warning,
        **result,
    }


# ==========================================
# INTRUSION PREDICTION HISTORY
# ==========================================

@router.get("/api/monitoring/intrusion-history")
def get_intrusion_history(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator"])
    ),
    db: Session = Depends(get_db),
):
    try:
        records = (
            db.query(PredictionHistory)
            .filter(PredictionHistory.user_id == current_user.id)
            .order_by(PredictionHistory.capture_time.desc())
            .all()
        )

        return {
            "status": "success",
            "module": "Intrusion Prediction History",
            "total_records": len(records),
            "history": [
                {
                    "id": record.id,
                    "capture_time": (
                        record.capture_time.isoformat()
                        if record.capture_time else None
                    ),
                    "protocol": record.protocol,
                    "source_ip": record.source_ip,
                    "destination_ip": record.destination_ip,
                    "packet_count": record.packet_count,
                    "predicted_category": record.predicted_category,
                    "category_probability": record.category_probability,
                    "attack_probability": record.attack_probability,
                    "risk_score": record.risk_score,
                }
                for record in records
            ],
        }
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve intrusion history: {str(exc)}",
        )


# ==========================================
# INTRUSION TREND ANALYSIS
# ==========================================

@router.get("/api/monitoring/intrusion-trends")
def get_intrusion_trends(
    current_user=Depends(
        require_role(["Security Analyst", "Administrator"])
    ),
    db: Session = Depends(get_db),
):
    try:
        records = (
            db.query(PredictionHistory)
            .filter(PredictionHistory.user_id == current_user.id)
            .order_by(PredictionHistory.capture_time.asc())
            .limit(5000)
            .all()
        )

        if not records:
            return {
                "status": "success",
                "module": "Intrusion Trend Analysis",
                "total_records": 0,
                "message": "No prediction history available yet.",
                "trend_status": "no_data",
                "average_attack_probability": 0,
                "highest_risk_score": 0,
                "category_distribution": {},
                "trend_points": [],
            }

        category_distribution: Dict[str, int] = {}
        time_buckets: Dict[str, Dict[str, float]] = {}

        total_attack_probability = 0.0
        highest_risk_score = 0.0

        for record in records:
            category = record.predicted_category or "Unknown"
            category_distribution[category] = category_distribution.get(category, 0) + 1

            attack_probability = float(record.attack_probability or 0)
            risk_score = float(record.risk_score or 0)

            total_attack_probability += attack_probability
            highest_risk_score = max(highest_risk_score, risk_score)

            if record.capture_time:
                interval = (
                    record.capture_time
                    .replace(second=0, microsecond=0)
                    .isoformat()
                )
                if interval not in time_buckets:
                    time_buckets[interval] = {
                        "flow_count": 0.0,
                        "attack_probability_total": 0.0,
                    }
                time_buckets[interval]["flow_count"] += 1.0
                time_buckets[interval]["attack_probability_total"] += attack_probability

        trend_points = []
        for interval, values in sorted(time_buckets.items()):
            count = int(values["flow_count"])
            trend_points.append({
                "time_interval": interval,
                "flow_count": count,
                "average_attack_probability": round(
                    values["attack_probability_total"] / max(count, 1),
                    2,
                ),
            })

        distinct_intervals = len(trend_points)

        return {
            "status": "success",
            "module": "Intrusion Trend Analysis",
            "total_records": len(records),
            "average_attack_probability": round(
                total_attack_probability / len(records),
                2,
            ),
            "highest_risk_score": round(highest_risk_score, 2),
            "category_distribution": category_distribution,
            "distinct_time_intervals": distinct_intervals,
            "trend_status": (
                "sufficient_intervals"
                if distinct_intervals >= 2
                else "collecting_historical_data"
            ),
            "trend_points": trend_points,
        }
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Intrusion trend analysis failed: {str(exc)}",
        )