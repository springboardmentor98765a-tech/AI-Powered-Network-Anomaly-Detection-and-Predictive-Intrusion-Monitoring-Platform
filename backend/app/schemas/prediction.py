from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class FormulaComponentItem(BaseModel):
    factor: str
    raw_value: float
    weight: float
    contribution: float


class RiskScoringDetail(BaseModel):
    risk_score_100: float
    risk_score_10: float
    risk_level: str
    formula_expression: str
    formula_components: list[FormulaComponentItem]
    high_risk_warning: bool
    warning_message: str | None = None
    recommended_checks: list[str]


class PredictedThreatResponse(BaseModel):
    id: int
    threat_name: str
    attack_category: str
    source_ip: str
    target_asset: str
    target_port: int | None = None
    prediction_horizon: str
    confidence_pct: float
    attack_probability_pct: float
    probability_level: str
    risk_score_100: float
    risk_score_10: float
    risk_level: str
    status: str
    notice_statement: str
    trigger_indicators: str
    recommended_preventive_action: str
    formula_components: list[FormulaComponentItem] = []
    model_source: str
    predicted_at: datetime


class IntrusionForecastResponse(BaseModel):
    id: int
    pattern_name: str
    attack_category: str
    target_endpoint: str
    historical_occurrences: int
    last_seen_window: str
    will_repeat: bool
    recurrence_verdict: str
    repeat_probability_pct: float
    forecast_window: str
    predicted_attack_volume: int
    trend_direction: str
    pattern_rationale: str
    forecasted_at: datetime

    class Config:
        from_attributes = True


class FlowPredictRequest(BaseModel):
    source_label: str = Field("Custom Network Flow", max_length=120)
    features: dict[str, float] = Field(..., description="CICIDS2017 flow feature dictionary")
    behavioral_override: float | None = Field(None, ge=0.0, le=100.0)
    save_to_threats: bool = Field(False, description="Optionally persist high-risk prediction as a predicted threat")


class FlowPredictResponse(BaseModel):
    is_threat_predicted: bool
    predicted_category: str
    most_likely_threat: str
    threat_notice: str
    attack_probability_pct: float
    probability_level: str
    confidence_pct: float
    destination_port: int
    model_votes: dict[str, str]
    class_probabilities: list[dict[str, Any]]
    risk_scoring: RiskScoringDetail


class PredictionOverviewResponse(BaseModel):
    overall_risk_score_100: float
    overall_risk_score_10: float
    overall_risk_level: str
    overall_attack_probability_pct: float
    overall_probability_level: str
    predicted_threats_count: int
    critical_risk_count: int
    repeating_patterns_count: int
    high_risk_warning: bool
    warning_banner: str | None = None
    recommended_checks: list[str]
    ensemble_accuracy_pct: float
    dataset_name: str
    training_rows: int
    raw_rows_scanned: int


class ForecastTimelinePoint(BaseModel):
    time_slot: str
    kind: str  # HISTORICAL | FORECAST
    historical_intrusions: int | None = None
    predicted_intrusions: int | None = None
    upper_bound: int | None = None
    lower_bound: int | None = None
    recurrence_probability_pct: float
    dominant_vector: str
