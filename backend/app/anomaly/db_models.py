from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class KnownEndpoint(Base):
    """An IP address we have already seen. Anything not here is 'new'."""

    __tablename__ = "known_endpoints"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(64), nullable=False, unique=True, index=True)
    # private | public | link_local | loopback | multicast | other
    scope = Column(String(20), nullable=False, default="other")
    first_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    first_session_id = Column(
        Integer, ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True
    )
    total_observations = Column(BigInteger, nullable=False, default=0)


class FlowDailyStat(Base):
    """
    Counts per (day, capture session, flow). Packets are deleted after 24 hours,
    but these summary rows are kept for 30 days so patterns can be recognised.
    Only counts are stored: no payload and no individual packets.
    """

    __tablename__ = "flow_daily_stats"

    id = Column(Integer, primary_key=True, index=True)
    day = Column(Date, nullable=False, index=True)               # UTC calendar day
    # Plain number, not a foreign key: the session's packets may be gone, the count stays.
    session_id = Column(Integer, nullable=False)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    transport = Column(String(10), nullable=False)
    protocol = Column(String(40), nullable=False)
    dst_port = Column(Integer, nullable=False, default=0)        # 0 means "no port" (e.g. ICMP)
    packets = Column(BigInteger, nullable=False, default=0)
    bytes = Column(BigInteger, nullable=False, default=0)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint(
            "day", "session_id", "src_ip", "dst_ip", "transport", "protocol", "dst_port",
            name="uq_flow_daily",
        ),
        Index("ix_flow_daily_src", "src_ip"),
        Index("ix_flow_daily_dst", "dst_ip"),
    )


class AccessDenial(Base):
    """A request refused because the user's role was not allowed."""

    __tablename__ = "access_denials"

    id = Column(Integer, primary_key=True, index=True)
    # Kept as NULL if the user is deleted later (security history stays)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    user_role = Column(String(100), nullable=True)
    client_ip = Column(String(64), nullable=True)
    endpoint = Column(String(255), nullable=False)
    method = Column(String(10), nullable=False, default="GET")
    required_roles = Column(String(255), nullable=True)
    occurred_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    __table_args__ = (Index("ix_denials_user_endpoint", "user_id", "endpoint"),)


class SuspiciousReport(Base):
    """An analyst's report sent to a team lead, and the lead's decision."""

    __tablename__ = "suspicious_reports"

    id = Column(Integer, primary_key=True, index=True)
    # The finding this report is about, for example "port_sweep:1.2.3.4:5.6.7.8:2950000"
    finding_id = Column(String(255), nullable=True, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    # e.g. port_sweep, new_ip, host_fanout, access_denied
    category = Column(String(50), nullable=False)
    source_ip = Column(String(64), nullable=True)
    target_ip = Column(String(64), nullable=True)
    risk_score = Column(Integer, nullable=False, default=0)          # 0-100
    risk_level = Column(String(20), nullable=False, default="informational")
    evidence = Column(JSON, nullable=True)                           # snapshot of the numbers
    session_id = Column(
        Integer, ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True
    )

    reported_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_team_id = Column(
        Integer, ForeignKey("teams.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # pending | action_taken | dismissed
    status = Column(String(20), nullable=False, default="pending", index=True)
    decided_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decision_note = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)