"""Standalone Local Wireshark/TShark Sensor Runner for NetShield AI.

Captures live packets on an authorized network interface (or reads a PCAP file),
aggregates metadata into network flows (without storing sensitive payloads),
and forwards extracted flow features to the FastAPI backend.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from network_sensor.config import SensorConfig
from network_sensor.feature_extractor import flow_to_feature_dict
from network_sensor.flow_extractor import (
    aggregate_packets_to_flows,
    capture_live_packets_tshark,
    parse_pcap_file,
)
from network_sensor.interface_manager import list_network_interfaces


class NetworkSensor:
    """Manages bounded packet capture cycles and backend telemetry ingestion."""

    def __init__(self, config: SensorConfig):
        self.config = config
        self.status = "Disconnected"

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.config.api_token:
            headers["Authorization"] = f"Bearer {self.config.api_token}"
        return headers

    def authenticate(self, identifier: str, password: str) -> str:
        resp = httpx.post(
            f"{self.config.backend_url}/api/auth/login",
            json={"identifier": identifier, "password": password},
            timeout=10,
        )
        resp.raise_for_status()
        token = resp.json()["access_token"]
        self.config.api_token = token
        self.status = "Connected"
        return token

    def push_batch(self, flows_payload: list[dict], stats_payload: dict, mode: str = "LIVE") -> dict:
        self.status = "Processing"
        payload = {
            "sensor_id": self.config.sensor_id,
            "mode": mode,
            "interface_name": self.config.capture_interface or "pcap_file",
            "packet_stats": stats_payload,
            "flows": flows_payload,
        }
        resp = httpx.post(
            f"{self.config.backend_url}/api/network/flows",
            json=payload,
            headers=self._headers(),
            timeout=30,
        )
        resp.raise_for_status()
        self.status = "Connected"
        return resp.json()

    def run_pcap(self, pcap_path: Path) -> dict:
        self.status = "Processing"
        packets = parse_pcap_file(
            pcap_path,
            tshark_path=self.config.tshark_path,
            max_packets=self.config.max_packets_per_batch,
        )
        flows, stats = aggregate_packets_to_flows(packets)
        flow_dicts = [flow_to_feature_dict(f) for f in flows]
        return self.push_batch(flow_dicts, stats, mode="LIVE")

    def run_live_cycle(self) -> dict:
        if not self.config.capture_interface:
            raise ValueError("No capture interface configured.")
        self.status = "Capturing"
        packets = capture_live_packets_tshark(
            interface=self.config.capture_interface,
            duration_sec=self.config.capture_duration_sec,
            max_packets=self.config.max_packets_per_batch,
            bpf_filter=self.config.capture_filter,
            tshark_path=self.config.tshark_path,
        )
        flows, stats = aggregate_packets_to_flows(packets)
        flow_dicts = [flow_to_feature_dict(f) for f in flows]
        return self.push_batch(flow_dicts, stats, mode="LIVE")


def main() -> None:
    parser = argparse.ArgumentParser(description="NetShield AI Wireshark/TShark Network Sensor")
    parser.add_argument("--list-interfaces", action="store_true", help="List available interfaces")
    parser.add_argument("--interface", type=str, default="", help="Interface name or index")
    parser.add_argument("--pcap", type=Path, default=None, help="Analyze a local .pcap/.pcapng file")
    parser.add_argument("--duration", type=int, default=10, help="Capture duration per cycle (sec)")
    parser.add_argument("--max-packets", type=int, default=500, help="Max packets per cycle")
    parser.add_argument("--filter", type=str, default="ip", help="BPF capture filter")
    parser.add_argument("--backend-url", type=str, default="http://127.0.0.1:8000")
    parser.add_argument("--username", type=str, default="")
    parser.add_argument("--password", type=str, default="")
    parser.add_argument("--token", type=str, default="")
    parser.add_argument("--loops", type=int, default=1, help="Number of capture cycles (0=infinite)")
    args = parser.parse_args()

    if args.list_interfaces:
        print(json.dumps(list_network_interfaces(), indent=2))
        return

    cfg = SensorConfig(
        backend_url=args.backend_url,
        capture_interface=args.interface,
        capture_filter=args.filter,
        capture_duration_sec=args.duration,
        max_packets_per_batch=args.max_packets,
        api_token=args.token,
    )
    sensor = NetworkSensor(cfg)

    if args.username and args.password:
        sensor.authenticate(args.username, args.password)

    if args.pcap is not None:
        result = sensor.run_pcap(args.pcap)
        print(json.dumps(result, indent=2))
        return

    count = 0
    while args.loops == 0 or count < args.loops:
        res = sensor.run_live_cycle()
        print(json.dumps(res, indent=2))
        count += 1
        if args.loops == 0 or count < args.loops:
            time.sleep(1)


if __name__ == "__main__":
    main()
