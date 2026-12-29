
from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class AgentDevice(Base):
    """A computer registered to a NetShield user."""

    __tablename__ = "agent_devices"

    id = Column(Integer, primary_key=True, index=True)

    device_key = Column(String(64), unique=True, nullable=False, index=True)
    owner_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    device_name = Column(String(100), nullable=False)
    hostname = Column(String(150), nullable=False)
    platform = Column(String(100), nullable=False)
    agent_version = Column(String(30), nullable=True)

    # Store only the password-style hash, never the original device token.
    token_hash = Column(String(255), nullable=False)

    status = Column(String(20), nullable=False, default="offline")
    last_seen = Column(DateTime(timezone=True), nullable=True)
    registered_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
    )
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class AgentCommand(Base):
    """A command requested by the dashboard for a registered device."""

    __tablename__ = "agent_commands"

    id = Column(Integer, primary_key=True, index=True)

    device_id = Column(
        Integer,
        ForeignKey("agent_devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    command = Column(String(20), nullable=False)  # start | stop
    status = Column(
        String(20),
        nullable=False,
        default="pending",
    )  # pending | claimed | completed | failed

    requested_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    claimed_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    result = Column(Text, nullable=True)

    __table_args__ = (
        Index("ix_agent_commands_device_status", "device_id", "status"),
    )
