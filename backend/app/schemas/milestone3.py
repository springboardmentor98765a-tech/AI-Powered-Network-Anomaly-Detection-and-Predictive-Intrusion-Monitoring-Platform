from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class PredictRequest(BaseModel):
    source_ip: str = Field(default="198.51.100.44", max_length=64)
    dest_ip: str = Field(default="10.0.0.15", max_length=64)
    src_port: int = Field(default=51422, ge=0, le=65535)
    dst_port: int = Field(default=80, ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=30)
    packet_count: int = Field(default=25, ge=1)
    byte_count: int = Field(default=3200, ge=0)
    duration_ms: float = Field(default=20.0, ge=0.0)
    mode: str = Field(default="DEMO", pattern="^(LIVE|DEMO)$")
    features: Dict[str, Any] = Field(default_factory=dict)
    persist: bool = True
    create_alert_on_attack: bool = True


class AlertUpdateRequest(BaseModel):
    status: str = Field(pattern="^(NEW|INVESTIGATING|RESOLVED|FALSE POSITIVE)$")
    notes: Optional[str] = Field(default=None, max_length=1000)


class IncidentCreateRequest(BaseModel):
    alert_id: int = Field(gt=0)
    title: Optional[str] = Field(default=None, max_length=255)
    assigned_to: Optional[int] = Field(default=None, gt=0)
    notes: Optional[str] = Field(default=None, max_length=2000)


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = Field(
        default=None, pattern="^(NEW|INVESTIGATING|RESOLVED|FALSE POSITIVE)$"
    )
    assigned_to: Optional[int] = Field(default=None, gt=0)
    notes: Optional[str] = Field(default=None, max_length=2000)


class ReportGenerateRequest(BaseModel):
    format: str = Field(default="json", pattern="^(json|csv|pdf)$")
    days: int = Field(default=30, ge=1, le=365)
    attack_category: Optional[str] = None


class ModelTrainRequest(BaseModel):
    confirm_retrain: bool = True
