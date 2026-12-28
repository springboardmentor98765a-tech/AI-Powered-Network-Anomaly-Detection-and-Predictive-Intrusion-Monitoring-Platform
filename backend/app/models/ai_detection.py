from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from app.db.session import Base


class AiWorkflowRun(Base):
    """Persisted execution record for an end-to-end ML prediction workflow."""

    __tablename__ = "ai_workflow_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_code = Column(String(40), unique=True, nullable=False, index=True)
    source_label = Column(String(140), nullable=False)
    model_used = Column(String(80), nullable=False)
    flows_analyzed = Column(Integer, nullable=False, default=0)
    attacks_detected = Column(Integer, nullable=False, default=0)
    safe_flows = Column(Integer, nullable=False, default=0)
    dominant_attack_type = Column(String(60), nullable=False, default="BENIGN")
    risk_level = Column(String(20), nullable=False, default="LOW")
    behavioral_status = Column(String(30), nullable=False, default="NORMAL")
    avg_risk_score = Column(Float, nullable=False, default=0.0)
    avg_confidence_pct = Column(Float, nullable=False, default=0.0)
    duration_ms = Column(Float, nullable=False, default=0.0)
    stage_summary_json = Column(Text, nullable=True)
    executed_by = Column(String(60), nullable=False, default="system")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    classifications = relationship("AiClassificationRecord", back_populates="workflow_run")


class AiClassificationRecord(Base):
    """Persisted attack classification output produced by the selected ML model."""

    __tablename__ = "ai_classification_records"

    id = Column(Integer, primary_key=True, index=True)
    classification_code = Column(String(40), unique=True, nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_port = Column(Integer, nullable=True)
    model_used = Column(String(80), nullable=False)
    verdict = Column(String(20), nullable=False, index=True)  # SAFE, RISKY
    attack_type = Column(String(60), nullable=False, index=True)
    confidence_pct = Column(Float, nullable=False, default=0.0)
    attack_probability_pct = Column(Float, nullable=False, default=0.0)
    risk_score_100 = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(20), nullable=False, default="LOW")
    behavioral_deviation_score = Column(Float, nullable=False, default=0.0)
    notes = Column(Text, nullable=True)
    workflow_run_id = Column(Integer, ForeignKey("ai_workflow_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    classified_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    workflow_run = relationship("AiWorkflowRun", back_populates="classifications")
