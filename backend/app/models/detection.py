from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base


class AnomalyDetection(Base):
    __tablename__ = "anomaly_detections"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(Integer, ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False, index=True)
    mode = Column(String(20), nullable=False, default="LIVE", index=True)
    is_simulated = Column(Boolean, nullable=False, default=False)

    is_anomaly = Column(Boolean, nullable=False, default=False, index=True)
    classification = Column(String(30), nullable=False, default="NORMAL", index=True)  # NORMAL | SUSPICIOUS | ANOMALOUS
    anomaly_score = Column(Float, nullable=False, default=0.0)
    raw_model_score = Column(Float, nullable=True)
    severity = Column(String(20), nullable=False, default="LOW", index=True)  # LOW | MEDIUM | HIGH | CRITICAL
    anomaly_type = Column(String(100), nullable=False, default="NORMAL_BASELINE")
    indicators = Column(JSON, nullable=True)
    explanation = Column(Text, nullable=True)
    model_used = Column(String(120), nullable=True)

    detected_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    flow = relationship("NetworkFlow", back_populates="anomalies")


class IntrusionPrediction(Base):
    __tablename__ = "intrusion_predictions"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(Integer, ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False, index=True)
    predicted_class = Column(String(64), nullable=False)
    attack_category = Column(String(64), nullable=False)
    threat_severity = Column(String(20), nullable=False, default="LOW")
    risk_score = Column(Float, nullable=False, default=0.0)
    confidence_score = Column(Float, nullable=True)
    explanation = Column(Text, nullable=True)
    predicted_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    flow = relationship("NetworkFlow", back_populates="predictions")


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    anomaly_id = Column(Integer, ForeignKey("anomaly_detections.id", ondelete="SET NULL"), nullable=True)
    prediction_id = Column(Integer, ForeignKey("intrusion_predictions.id", ondelete="SET NULL"), nullable=True)

    attack_category = Column(String(64), nullable=False)
    source_ip = Column(String(64), nullable=False, index=True)
    dest_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=False, default=0)
    dst_port = Column(Integer, nullable=False, default=0)
    protocol = Column(String(30), nullable=False)
    severity = Column(String(20), nullable=False, index=True)
    risk_score = Column(Float, nullable=False, default=0.0)
    explanation = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default="NEW", index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False)
    assigned_to = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(255), nullable=False)
    status = Column(String(30), nullable=False, default="NEW", index=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class MLModel(Base):
    __tablename__ = "ml_models"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(120), unique=True, nullable=False)
    model_type = Column(String(50), nullable=False)
    version = Column(String(30), nullable=False, default="1.0.0")
    artifact_path = Column(String(255), nullable=True)
    status = Column(String(30), nullable=False, default="TRAINED")
    is_active = Column(Boolean, nullable=False, default=True)
    trained_at = Column(DateTime(timezone=True), server_default=func.now())

    metrics = relationship("ModelMetric", back_populates="model", cascade="all, delete-orphan")


class ModelMetric(Base):
    __tablename__ = "model_metrics"

    id = Column(Integer, primary_key=True, index=True)
    model_id = Column(Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True)
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    roc_auc = Column(Float, nullable=True)
    false_positive_rate = Column(Float, nullable=False)
    detection_rate = Column(Float, nullable=False)
    confusion_matrix = Column(JSON, nullable=True)
    feature_importance = Column(JSON, nullable=True)
    notes = Column(Text, nullable=True)
    evaluated_at = Column(DateTime(timezone=True), server_default=func.now())

    model = relationship("MLModel", back_populates="metrics")


class PredictionHistory(Base):
    __tablename__ = "prediction_history"

    id = Column(Integer, primary_key=True, index=True)
    model_id = Column(Integer, ForeignKey("ml_models.id", ondelete="SET NULL"), nullable=True)
    flow_id = Column(Integer, ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=True)
    predicted_class = Column(String(64), nullable=False)
    attack_category = Column(String(64), nullable=False)
    threat_severity = Column(String(20), nullable=False)
    risk_score = Column(Float, nullable=False)
    confidence_score = Column(Float, nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
