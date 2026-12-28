from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, String, DateTime, Text
from app.db.session import Base


class AttackTrendPattern(Base):
    """Persisted recurring temporal attack pattern observed across telemetry and alerts."""

    __tablename__ = "attack_trend_patterns"

    id = Column(Integer, primary_key=True, index=True)
    pattern_code = Column(String(40), unique=True, nullable=False, index=True)
    title = Column(String(150), nullable=False)
    attack_category = Column(String(50), nullable=False, index=True)
    day_of_week = Column(String(20), nullable=False, index=True)
    time_window_utc = Column(String(40), nullable=False)
    peak_hour = Column(Integer, nullable=False, default=17)
    occurrences_30d = Column(Integer, nullable=False, default=1)
    avg_risk_score = Column(Float, nullable=False, default=75.0)
    confidence_pct = Column(Float, nullable=False, default=90.0)
    trend_status = Column(String(25), nullable=False, default="RECURRING", index=True)
    observed_evidence = Column(Text, nullable=False)
    recommended_control = Column(Text, nullable=False)
    last_observed_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
