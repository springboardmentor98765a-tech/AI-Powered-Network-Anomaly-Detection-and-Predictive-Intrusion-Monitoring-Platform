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
    started_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    stopped_at = Column(DateTime(timezone=True), nullable=True)
    # running | stopped | error | interrupted
    status = Column(String(20), nullable=False, default="running")

    packets_captured = Column(BigInteger, nullable=False, default=0)   # lines TShark produced
    packets_stored = Column(BigInteger, nullable=False, default=0)     # rows saved to the database
    bytes_total = Column(BigInteger, nullable=False, default=0)        # sum of stored packet sizes
    queue_dropped = Column(Integer, nullable=False, default=0)         # lost because processing lagged
    db_dropped = Column(Integer, nullable=False, default=0)            # lost because the database failed
    malformed = Column(Integer, nullable=False, default=0)             # lines that could not be read

    local_addresses = Column(JSON, nullable=True)                      # this computer's IPs, for direction
    stop_reason = Column(String(255), nullable=True)


class CapturedPacket(Base):
    """Metadata of one packet. There is deliberately no payload column."""

    __tablename__ = "captured_packets"

    id = Column(BigInteger, primary_key=True)
    session_id = Column(
        Integer, ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False
    )
    captured_at = Column(DateTime(timezone=True), nullable=False)
    src_ip = Column(String(45))          # 45 characters is the longest possible IPv6 text
    dst_ip = Column(String(45))
    src_port = Column(Integer)
    dst_port = Column(Integer)
    transport = Column(String(10), nullable=False)      # TCP, UDP, ICMP, ICMPv6, ARP, ...
    protocol = Column(String(40), nullable=False)       # display name, for example HTTPS
    basis = Column(String(12), nullable=False)          # header | dissector | port_guess
    encrypted = Column(Boolean, nullable=False, default=False)
    length = Column(Integer, nullable=False)            # frame bytes (Wireshark's Frame length)
    direction = Column(String(24), nullable=False)
    tcp_flags = Column(Integer)
    stack = Column(String(120))

    __table_args__ = (
        Index("ix_packets_session_time", "session_id", "captured_at"),  # time windows and timeline
        Index("ix_packets_session_src", "session_id", "src_ip"),        # top source IPs
        Index("ix_packets_session_dst", "session_id", "dst_ip"),        # top destination IPs
        Index("ix_packets_captured_at", "captured_at"),                 # the 24-hour cleanup
    )