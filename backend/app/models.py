import enum

from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    Text,
    Float,
    UniqueConstraint,
    func
)

from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import JSON

from .database import Base


# ==========================================
# USER ROLES
# ==========================================

class Role(str, enum.Enum):

    SECURITY_ANALYST = "SECURITY_ANALYST"
    SOC_TEAM = "SOC_TEAM"
    ENTERPRISE = "ENTERPRISE"
    ADMINISTRATOR = "ADMINISTRATOR"


# ==========================================
# ACCOUNT APPROVAL STATUS
# ==========================================

class ApprovalStatus(str, enum.Enum):

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


# ==========================================
# USER DATABASE MODEL
# ==========================================

class User(Base):

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    full_name: Mapped[str] = mapped_column(
        String(120)
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True
    )

    password_hash: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True
    )

    role: Mapped[Role] = mapped_column(
        Enum(Role),
        default=Role.SECURITY_ANALYST
    )

    organization_name: Mapped[str | None] = mapped_column(
        String(180),
        nullable=True
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=False
    )

    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        default=False
    )

    approval_status: Mapped[ApprovalStatus] = mapped_column(
        Enum(ApprovalStatus),
        default=ApprovalStatus.PENDING,
        nullable=False
    )

    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    rejection_reason: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )

# ==========================================
# ALERT SOURCE
# ==========================================

class AlertSource(str, enum.Enum):

    HISTORICAL = "HISTORICAL"
    LIVE = "LIVE"


# ==========================================
# ALERT SEVERITY
# ==========================================

class AlertSeverity(str, enum.Enum):

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ==========================================
# ALERT STATUS
# ==========================================

class AlertStatus(str, enum.Enum):

    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"

# ==========================================
# SECURITY ALERT DATABASE MODEL
# ==========================================

 
class SecurityAlert(Base):

    __tablename__ = "security_alerts"

    __table_args__ = (
        UniqueConstraint(
            "source",
            "source_reference",
            name="uq_alert_source_reference"
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    source: Mapped[AlertSource] = mapped_column(
        Enum(AlertSource),
        nullable=False
    )

    source_reference: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    attack_type: Mapped[str] = mapped_column(
        String(150),
        nullable=False
    )

    severity: Mapped[AlertSeverity] = mapped_column(
        Enum(AlertSeverity),
        default=AlertSeverity.MEDIUM,
        nullable=False,
        index=True
    )

    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus),
        default=AlertStatus.NEW,
        nullable=False,
        index=True
    )

    protocol: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    source_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True
    )

    destination_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True
    )

    source_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    destination_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    flow_duration: Mapped[float | None] = mapped_column(
        Float,
        nullable=True
    )

    confidence_score: Mapped[float | None] = mapped_column(
        Float,
        nullable=True
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True
    )

    acknowledged_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    resolved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    resolution_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    detected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

   # ==========================================
    # MODULE 5 - SECURITY RISK ASSESSMENT
    # ==========================================

    risk_score: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    risk_level: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True
    )

    priority: Mapped[str | None] = mapped_column(
        String(10),
        nullable=True
    )

    risk_policy_version: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True
    )

    risk_factors: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True
    )

    is_anomaly: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True
    )

    occurrence_count: Mapped[int] = mapped_column(
        Integer,
        default=1,
        server_default="1",
        nullable=False
    )

    asset_criticality: Mapped[str] = mapped_column(
        String(20),
        default="UNKNOWN",
        server_default="UNKNOWN",
        nullable=False
    )

    response_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    correlation_key: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True
    )


    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )

# ==========================================
# ALERT HISTORY DATABASE MODEL
# ==========================================

class AlertHistory(Base):

    __tablename__ = "alert_history"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    alert_id: Mapped[int] = mapped_column(
        ForeignKey("security_alerts.id"),
        nullable=False,
        index=True
    )

    action: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )

    previous_status: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    new_status: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    previous_value: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    new_value: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    performed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

# ==========================================
# INCIDENT STATUS
# ==========================================

class IncidentStatus(str, enum.Enum):

    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


# ==========================================
# SECURITY INCIDENT DATABASE MODEL
# ==========================================

    

class SecurityIncident(Base):

    __tablename__ = "security_incidents"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    title: Mapped[str] = mapped_column(
        String(200),
        nullable=False
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )

    severity: Mapped[AlertSeverity] = mapped_column(
        Enum(AlertSeverity),
        default=AlertSeverity.MEDIUM,
        nullable=False,
        index=True
    )

    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus),
        default=IncidentStatus.OPEN,
        nullable=False,
        index=True
    )

    created_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False
    )

    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True
    )

    contained_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    resolved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    resolution_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    closed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

# ==========================================
    # MODULE 5 - INCIDENT RISK AND PRIORITY
    # ==========================================

    risk_score: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True
    )

    risk_level: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True
    )

    priority: Mapped[str | None] = mapped_column(
        String(10),
        nullable=True
    )

    response_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    escalated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )

    escalation_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    disposition: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )


# ==========================================
# INCIDENT ALERT RELATIONSHIP
# ==========================================

class IncidentAlert(Base):

    __tablename__ = "incident_alerts"

    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "alert_id",
            name="uq_incident_alert"
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("security_incidents.id"),
        nullable=False,
        index=True
    )

    alert_id: Mapped[int] = mapped_column(
        ForeignKey("security_alerts.id"),
        nullable=False,
        index=True
    )

    linked_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False
    )

    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )


# ==========================================
# INCIDENT HISTORY DATABASE MODEL
# ==========================================

class IncidentHistory(Base):

    __tablename__ = "incident_history"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("security_incidents.id"),
        nullable=False,
        index=True
    )

    action: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )

    previous_status: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    new_status: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True
    )

    previous_value: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    new_value: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    performed_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

# ==========================================
# SECURITY TEAM DATABASE MODEL
# ==========================================

class SecurityTeam(Base):

    __tablename__ = "security_teams"

    __table_args__ = (
        UniqueConstraint(
            "organization_name",
            "name",
            name="uq_security_team_name"
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    name: Mapped[str] = mapped_column(
        String(150),
        nullable=False
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    organization_name: Mapped[str] = mapped_column(
        String(180),
        nullable=False,
        index=True
    )

    leader_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )

    created_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )


# ==========================================
# SECURITY TEAM MEMBERSHIP MODEL
# ==========================================

class SecurityTeamMember(Base):

    __tablename__ = "security_team_members"

    __table_args__ = (
        UniqueConstraint(
            "team_id",
            "user_id",
            name="uq_security_team_member"
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    team_id: Mapped[int] = mapped_column(
        ForeignKey("security_teams.id"),
        nullable=False,
        index=True
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    assigned_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"),
        nullable=False
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )

    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    removed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )


# ==========================================
# MODULE 5 - SECURITY ALERT EVENT TRACKING
# ==========================================

class SecurityAlertEvent(Base):

    __tablename__ = "security_alert_events"

    __table_args__ = (
        UniqueConstraint(
            "source",
            "source_reference",
            name="uq_security_alert_event_reference"
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    alert_id = Column(
        Integer,
        ForeignKey("security_alerts.id"),
        nullable=False,
        index=True
    )

    source = Column(
        String(30),
        nullable=False
    )

    source_reference = Column(
        String(255),
        nullable=False
    )

    confidence_score = Column(
        Float,
        nullable=True
    )

    is_anomaly = Column(
        Boolean,
        nullable=True
    )

    event_type = Column(
        String(30),
        nullable=False
    )

    risk_score = Column(
        Integer,
        nullable=True
    )

    priority = Column(
        String(10),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

class SecurityNotification(Base):
    __tablename__ = "security_notifications"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    event_type = Column(String(40), nullable=False)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    priority = Column(String(10), nullable=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id"), nullable=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    read_at = Column(DateTime(timezone=True), nullable=True)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"
    user_id = Column(Integer, ForeignKey("users.id"), primary_key=True)
    threat_alerts = Column(Boolean, nullable=False, default=True)
    escalations = Column(Boolean, nullable=False, default=True)
    incident_updates = Column(Boolean, nullable=False, default=True)
    minimum_priority = Column(String(10), nullable=False, default="P2")


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    token_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
