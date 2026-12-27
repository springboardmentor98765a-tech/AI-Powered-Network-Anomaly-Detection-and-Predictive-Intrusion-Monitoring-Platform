from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AnomalyAnalyzeRequest(BaseModel):
    source_ip: str = Field(default="192.168.1.50", max_length=64)
    dest_ip: str = Field(default="10.0.0.10", max_length=64)
    src_port: int = Field(default=51422, ge=0, le=65535)
    dst_port: int = Field(default=80, ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=30)
    packet_count: int = Field(default=10, ge=1)
    byte_count: int = Field(default=1200, ge=0)
    duration_ms: float = Field(default=50.0, ge=0.0)
    mode: str = Field(default="DEMO", pattern="^(LIVE|DEMO)$")
    features: Dict[str, Any] = Field(default_factory=dict)
    persist: bool = True


class AnomalyDetectionOut(BaseModel):
    id: int
    flow_id: int
    mode: str
    is_simulated: bool
    is_anomaly: bool
    classification: str
    anomaly_score: float
    raw_model_score: Optional[float] = None
    severity: str
    anomaly_type: str
    indicators: List[Dict[str, Any]] = Field(default_factory=list)
    explanation: Optional[str] = None
    model_used: Optional[str] = None
    detected_at: Optional[str] = None
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    ground_truth_label: Optional[str] = None
