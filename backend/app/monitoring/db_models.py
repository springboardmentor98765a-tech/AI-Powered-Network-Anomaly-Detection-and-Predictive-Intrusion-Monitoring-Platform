
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
)

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class CaptureSession(Base):
    """One monitoring run: from Start to Stop."""

    __tablename__ = "capture_sessions"

    id = Column(Integer, primary_key=True, index=True)
    interface_id = Column(String(255), nullable=False)
    interface_name = Column(String(255), nullable=False)

    # Who started it. Kept as NULL if the user is deleted later.
    started_by = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Registered computer that created this capture session.
    agent_device_id = Column(
        Integer,
        ForeignKey("agent_devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    started_at = Column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
        index=True,
    )
    stopped_at = Column(DateTime(timezone=True), nullable=True)

    # running | stopped | error | interrupted
    status = Column(String(20), nullable=False, default="running")

    packets_captured = Column(BigInteger, nullable=False, default=0)
    packets_stored = Column(BigInteger, nullable=False, default=0)
    bytes_total = Column(BigInteger, nullable=False, default=0)
    queue_dropped = Column(Integer, nullable=False, default=0)
    db_dropped = Column(Integer, nullable=False, default=0)
    malformed = Column(Integer, nullable=False, default=0)

    local_addresses = Column(JSON, nullable=True)
    stop_reason = Column(String(255), nullable=True)


class CapturedPacket(Base):
    """Metadata of one packet. There is deliberately no payload column."""

    __tablename__ = "captured_packets"

    id = Column(BigInteger, primary_key=True)

    session_id = Column(
        Integer,
        ForeignKey("capture_sessions.id", ondelete="CASCADE"),
        nullable=False,
    )

    captured_at = Column(DateTime(timezone=True), nullable=False)

    src_ip = Column(String(45))
    dst_ip = Column(String(45))
    src_port = Column(Integer)
    dst_port = Column(Integer)

    transport = Column(String(10), nullable=False)
    protocol = Column(String(40), nullable=False)
    basis = Column(String(12), nullable=False)
    encrypted = Column(Boolean, nullable=False, default=False)
    length = Column(Integer, nullable=False)
    direction = Column(String(24), nullable=False)
    tcp_flags = Column(Integer)
    stack = Column(String(120))

    __table_args__ = (
        Index(
            "ix_packets_session_time",
            "session_id",
            "captured_at",
        ),
        Index(
            "ix_packets_session_src",
            "session_id",
            "src_ip",
        ),
        Index(
            "ix_packets_session_dst",
            "session_id",
            "dst_ip",
        ),
        Index(
            "ix_packets_captured_at",
            "captured_at",
        ),
    )
