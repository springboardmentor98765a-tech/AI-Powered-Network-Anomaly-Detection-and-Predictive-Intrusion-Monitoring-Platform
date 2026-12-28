from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel


class TrafficFinding(BaseModel):
    metric: str
    observed: str
    baseline: str
    severity: str
    diagnosis: str


class TrafficAnalyticsResponse(BaseModel):
    overall_status: str
    status_label: str
    headline: str
    ai_narrative: str
    anomaly_score_100: float
    total_packets: int
    total_bytes: int
    inbound_packets: int
    outbound_packets: int
    internal_packets: int
    peak_interval_packets: int
    avg_interval_packets: float
    spike_ratio: float
    suspicious_ip_overlap_count: int
    monitoring_route: str
    protocol_breakdown: list[dict[str, Any]]
    direction_breakdown: list[dict[str, Any]]
    time_series: list[dict[str, Any]]
    top_sources: list[dict[str, Any]]
    findings: list[TrafficFinding]
    evaluated_at: datetime


class ThreatIntelRecord(BaseModel):
    record_id: str
    source_type: str
    source_route: str
    title: str
    category: str
    source_ip: str
    target: str
    severity: str
    risk_score_100: float
    probability_or_confidence_pct: float
    status: str
    summary: str
    recommended_action: str
    timestamp: datetime


class ThreatReportResponse(BaseModel):
    generated_at: datetime
    total_records: int
    predictions_count: int
    alerts_count: int
    incidents_count: int
    classifications_count: int
    critical_high_count: int
    avg_risk_score: float
    severity_distribution: list[dict[str, Any]]
    source_distribution: list[dict[str, Any]]
    records: list[ThreatIntelRecord]


class SecurityMetricPillar(BaseModel):
    key: str
    name: str
    score_100: float
    status: str
    source: str
    detail: str
    methodology: str


class SubsystemHealthItem(BaseModel):
    component: str
    status: str
    latency_ms: Optional[float] = None
    health_score_100: float
    notes: str


class SecurityMetricsResponse(BaseModel):
    overall_security_score: float
    posture_grade: str
    evaluated_at: datetime
    pillars: list[SecurityMetricPillar]
    subsystems: list[SubsystemHealthItem]
    model_comparison: list[dict[str, Any]]


class AttackTrendPatternItem(BaseModel):
    id: int
    pattern_code: str
    title: str
    attack_category: str
    day_of_week: str
    time_window_utc: str
    peak_hour: int
    occurrences_30d: int
    avg_risk_score: float
    confidence_pct: float
    trend_status: str
    observed_evidence: str
    recommended_control: str
    last_observed_at: datetime

    class Config:
        from_attributes = True


class AttackTrendsResponse(BaseModel):
    evaluated_at: datetime
    total_tracked_events: int
    peak_day: str
    peak_time_window: str
    dominant_attack_category: str
    recurring_windows_count: int
    weekday_distribution: list[dict[str, Any]]
    hourly_distribution: list[dict[str, Any]]
    category_distribution: list[dict[str, Any]]
    patterns: list[AttackTrendPatternItem]


class AnalyticsOverviewResponse(BaseModel):
    traffic_status: str
    traffic_spike_ratio: float
    total_intel_records: int
    critical_high_intel: int
    overall_security_score: float
    ml_model_accuracy_100: float
    peak_attack_window: str
    recurring_patterns_count: int
    evaluated_at: datetime
