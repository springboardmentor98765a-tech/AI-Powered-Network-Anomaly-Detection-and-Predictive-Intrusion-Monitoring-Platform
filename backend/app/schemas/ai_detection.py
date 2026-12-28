from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class AiDetectionOverviewResponse(BaseModel):
    selected_model_name: str
    selected_model_accuracy_pct: float
    selected_model_f1_macro_pct: float
    selected_model_cv_pct: float
    algorithms_evaluated: int
    total_classifications: int
    risky_classifications: int
    safe_classifications: int
    workflow_runs_count: int
    behavioral_status: str
    dataset_name: str
    artifact_ready: bool
    artifact_filename: str
    evaluated_at: datetime


class FlowClassificationRequest(BaseModel):
    source_ip: str = Field(default="198.51.100.42", min_length=1, max_length=45)
    destination_port: int = Field(default=80, ge=1, le=65535)
    flow_duration: float = Field(default=120000.0, ge=0.0)
    total_fwd_packets: float = Field(default=12.0, ge=0.0)
    total_bwd_packets: float = Field(default=4.0, ge=0.0)
    fwd_packet_len_mean: float = Field(default=240.0, ge=0.0)
    bwd_packet_len_mean: float = Field(default=480.0, ge=0.0)
    flow_bytes_per_s: float = Field(default=45000.0, ge=0.0)
    flow_packets_per_s: float = Field(default=180.0, ge=0.0)
    flow_iat_mean: float = Field(default=6500.0, ge=0.0)
    syn_flag_count: float = Field(default=1.0, ge=0.0)
    rst_flag_count: float = Field(default=0.0, ge=0.0)
    psh_flag_count: float = Field(default=1.0, ge=0.0)
    ack_flag_count: float = Field(default=1.0, ge=0.0)
    label_hint: Optional[str] = Field(default=None, max_length=120)
    features: Optional[dict[str, float]] = None


class FlowClassificationResult(BaseModel):
    classification_code: str
    source_ip: str
    destination_port: int
    model_used: str
    verdict: str
    attack_type: str
    confidence_pct: float
    attack_probability_pct: float
    risk_score_100: float
    risk_level: str
    behavioral_deviation_score: float
    class_probabilities: list[dict[str, Any]]
    top_feature_signals: list[dict[str, Any]]
    recommendation: str
    classified_at: datetime


class ClassificationHistoryItem(BaseModel):
    id: int
    classification_code: str
    source_ip: str
    destination_port: Optional[int]
    model_used: str
    verdict: str
    attack_type: str
    confidence_pct: float
    attack_probability_pct: float
    risk_score_100: float
    risk_level: str
    behavioral_deviation_score: float
    notes: Optional[str]
    classified_at: datetime

    class Config:
        from_attributes = True


class BehavioralFeatureProfile(BaseModel):
    feature: str
    baseline_mean: float
    observed_value: float
    z_score: float
    status: str
    assessment: str


class BehavioralAnalysisResponse(BaseModel):
    overall_status: str
    behavioral_health_score_100: float
    nominal_metrics_count: int
    deviation_metrics_count: int
    active_suspicious_count: int
    total_packets_inspected: int
    summary: str
    feature_profiles: list[BehavioralFeatureProfile]
    network_metrics: list[dict[str, Any]]
    evaluated_at: datetime


class WorkflowStageItem(BaseModel):
    step: int
    key: str
    name: str
    status: str
    metric_label: str
    description: str
    route: Optional[str] = None


class WorkflowRunItem(BaseModel):
    id: int
    run_code: str
    source_label: str
    model_used: str
    flows_analyzed: int
    attacks_detected: int
    safe_flows: int
    dominant_attack_type: str
    risk_level: str
    behavioral_status: str
    avg_risk_score: float
    avg_confidence_pct: float
    duration_ms: float
    executed_by: str
    created_at: datetime

    class Config:
        from_attributes = True


class PredictionWorkflowResponse(BaseModel):
    pipeline_status: str
    active_model: str
    stages: list[WorkflowStageItem]
    recent_runs: list[WorkflowRunItem]
    evaluated_at: datetime
