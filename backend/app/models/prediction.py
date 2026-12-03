from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, Boolean, String, DateTime, Text
from app.db.session import Base


class PredictedThreat(Base):
    __tablename__ = "predicted_threats"

    id = Column(Integer, primary_key=True, index=True)
    threat_name = Column(String(150), nullable=False)
    attack_category = Column(String(50), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    target_asset = Column(String(120), nullable=False)
    target_port = Column(Integer, nullable=True)
    prediction_horizon = Column(String(50), nullable=False, default="Next 30 mins")
    confidence_pct = Column(Float, nullable=False)
    attack_probability_pct = Column(Float, nullable=False)
    probability_level = Column(String(20), nullable=False)  # Low, Medium, High, Very High
    risk_score_100 = Column(Float, nullable=False)
    risk_score_10 = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False, index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(30), nullable=False, default="PREDICTED", index=True)  # PREDICTED, MONITORING, MITIGATED
    notice_statement = Column(Text, nullable=False)
    trigger_indicators = Column(Text, nullable=False)
    recommended_preventive_action = Column(Text, nullable=False)
    formula_breakdown_json = Column(Text, nullable=True)
    model_source = Column(String(80), nullable=False, default="Hybrid Ensemble (XGBoost + Random Forest)")
    predicted_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)


class IntrusionForecast(Base):
    __tablename__ = "intrusion_forecasts"

    id = Column(Integer, primary_key=True, index=True)
    pattern_name = Column(String(150), nullable=False)
    attack_category = Column(String(50), nullable=False, index=True)
    target_endpoint = Column(String(120), nullable=False)
    historical_occurrences = Column(Integer, nullable=False, default=1)
    last_seen_window = Column(String(80), nullable=False)
    will_repeat = Column(Boolean, nullable=False, default=True)
    recurrence_verdict = Column(String(30), nullable=False, index=True)  # LIKELY_TO_REPEAT, ESCALATING, STABLE_LOW, DORMANT
    repeat_probability_pct = Column(Float, nullable=False)
    forecast_window = Column(String(50), nullable=False)
    predicted_attack_volume = Column(Integer, nullable=False, default=0)
    trend_direction = Column(String(20), nullable=False, default="UPWARD")  # UPWARD, SPIKE, STABLE, DOWNWARD
    pattern_rationale = Column(Text, nullable=False)
    forecasted_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)


class PredictionInferenceRun(Base):
    __tablename__ = "prediction_inference_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_type = Column(String(40), nullable=False, default="FLOW_INFERENCE")
    source_label = Column(String(120), nullable=False)
    predicted_category = Column(String(50), nullable=False)
    attack_probability_pct = Column(Float, nullable=False)
    probability_level = Column(String(20), nullable=False)
    confidence_pct = Column(Float, nullable=False)
    risk_score_100 = Column(Float, nullable=False)
    risk_score_10 = Column(Float, nullable=False)
    risk_level = Column(String(20), nullable=False)
    high_risk_warning = Column(Boolean, nullable=False, default=False)
    executed_by = Column(String(60), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
