from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class FlowItemIn(BaseModel):
    source_ip: str = Field(min_length=1, max_length=64)
    dest_ip: str = Field(min_length=1, max_length=64)
    src_port: int = Field(ge=0, le=65535, default=0)
    dst_port: int = Field(ge=0, le=65535, default=0)
    protocol: str = Field(min_length=1, max_length=30)
    packet_count: int = Field(ge=1, default=1)
    byte_count: int = Field(ge=0, default=0)
    duration_ms: float = Field(ge=0.0, default=0.0)
    timestamp: Optional[str] = None
    ground_truth_label: Optional[str] = None
    features: Dict[str, Any] = Field(default_factory=dict)


class PacketStatsIn(BaseModel):
    total_packets: int = Field(ge=0, default=0)
    incoming_packets: int = Field(ge=0, default=0)
    outgoing_packets: int = Field(ge=0, default=0)
    total_flows: int = Field(ge=0, default=0)
    active_connections: int = Field(ge=0, default=0)
    protocol_distribution: Dict[str, int] = Field(default_factory=dict)


class FlowBatchIn(BaseModel):
    sensor_id: str = Field(default="local-tshark-sensor-01", max_length=100)
    mode: str = Field(default="LIVE", pattern="^(LIVE|DEMO)$")
    interface_name: Optional[str] = None
    packet_stats: Optional[PacketStatsIn] = None
    flows: List[FlowItemIn] = Field(default_factory=list)


class MonitoringStartRequest(BaseModel):
    mode: str = Field(default="DEMO", pattern="^(LIVE|DEMO)$")
    interface_name: Optional[str] = None
    capture_filter: str = Field(default="ip", max_length=120)
    duration_sec: int = Field(default=10, ge=2, le=60)
    batch_size: int = Field(default=15, ge=1, le=100)


class DemoReplayRequest(BaseModel):
    batch_size: int = Field(default=20, ge=1, le=100)
    category: Optional[str] = None
