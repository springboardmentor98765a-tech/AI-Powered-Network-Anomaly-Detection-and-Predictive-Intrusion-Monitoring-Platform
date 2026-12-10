from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, Boolean, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from app.db.session import Base


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_code = Column(String(30), unique=True, nullable=False, index=True)
    predicted_threat_id = Column(Integer, ForeignKey("predicted_threats.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(160), nullable=False)
    attack_category = Column(String(50), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    target_port = Column(Integer, nullable=True)
    intended_target = Column(String(150), nullable=False)
    reason_generated = Column(Text, nullable=False)
    risk_score_100 = Column(Float, nullable=False)
    risk_score_10 = Column(Float, nullable=False)
    priority_tier = Column(String(20), nullable=False, index=True)  # CRITICAL, HIGH, MEDIUM, LOW
    priority_label = Column(String(50), nullable=False)
    risk_source_note = Column(String(255), nullable=False)
    status = Column(String(25), nullable=False, default="ACTIVE", index=True)  # ACTIVE, ACKNOWLEDGED, RESOLVED
    action_taken = Column(String(40), nullable=False, default="Logged")  # Blocked, Rate Limited, Logged
    notification_dispatched = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    incident = relationship("SecurityIncident", back_populates="alert", uselist=False)
    dispatches = relationship("NotificationDispatch", back_populates="alert", cascade="all, delete-orphan")


class SecurityIncident(Base):
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(30), unique=True, nullable=False, index=True)
    alert_id = Column(Integer, ForeignKey("threat_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(160), nullable=False)
    reason_generated = Column(Text, nullable=False)
    source_ip = Column(String(45), nullable=False)
    destination_ip = Column(String(45), nullable=False)
    target_port = Column(Integer, nullable=True)
    intended_target = Column(String(150), nullable=False)
    risk_score_100 = Column(Float, nullable=False)
    priority_tier = Column(String(20), nullable=False, index=True)
    status = Column(String(25), nullable=False, default="OPEN", index=True)  # OPEN, IN_PROGRESS, COMPLETED
    assigned_to_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_to_name = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    completed_at = Column(DateTime, nullable=True)

    alert = relationship("ThreatAlert", back_populates="incident")
    notes = relationship("IncidentNote", back_populates="incident", cascade="all, delete-orphan", order_by="IncidentNote.created_at.desc()")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_username = Column(String(50), nullable=False)
    author_name = Column(String(100), nullable=False)
    note_text = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    incident = relationship("SecurityIncident", back_populates="notes")


class UserNotificationPreference(Base):
    __tablename__ = "user_notification_preferences"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    encrypted_email = Column(Text, nullable=True)
    encrypted_mobile = Column(Text, nullable=True)
    masked_email = Column(String(120), nullable=True)
    masked_mobile = Column(String(40), nullable=True)
    preferred_channel = Column(String(20), nullable=False, default="BOTH")  # EMAIL, MOBILE, BOTH, NONE
    push_enabled = Column(Boolean, nullable=False, default=True)
    min_priority_for_push = Column(String(20), nullable=False, default="MEDIUM")  # CRITICAL, HIGH, MEDIUM, LOW
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class NotificationDispatch(Base):
    __tablename__ = "notification_dispatches"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("threat_alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    recipient_username = Column(String(50), nullable=False)
    channel = Column(String(25), nullable=False, index=True)  # EMAIL, MOBILE_PUSH
    recipient_masked = Column(String(120), nullable=False)
    priority_tier = Column(String(20), nullable=False)
    risk_score_100 = Column(Float, nullable=False)
    message_summary = Column(Text, nullable=False)
    delivery_status = Column(String(25), nullable=False, default="DELIVERED")
    sent_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)

    alert = relationship("ThreatAlert", back_populates="dispatches")
