"""Configuration for the NetShield AI Network Sensor."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class SensorConfig:
    backend_url: str = os.getenv("BACKEND_URL", "http://127.0.0.1:8000")
    tshark_path: str = os.getenv("TSHARK_PATH", "")
    capture_interface: str = os.getenv("SENSOR_CAPTURE_INTERFACE", "")
    capture_filter: str = os.getenv("SENSOR_CAPTURE_FILTER", "ip")
    capture_duration_sec: int = int(os.getenv("SENSOR_CAPTURE_DURATION", "10"))
    max_packets_per_batch: int = int(os.getenv("SENSOR_MAX_PACKETS", "500"))
    sensor_id: str = os.getenv("SENSOR_ID", "local-tshark-sensor-01")
    api_token: str = os.getenv("SENSOR_API_TOKEN", "")
