from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON, String
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base


class NetworkInterface(Base):
    __tablename__ = "network_interfaces"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)
    friendly_name = Column(String(255), nullable=False)
    source = Column(String(50), nullable=False, default="os_psutil")
    ip_address = Column(String(64), nullable=True)
    is_up = Column(Boolean, default=True, nullable=False)
    is_selected = Column(Boolean, default=False, nullable=False)
    tshark_available = Column(Boolean, default=False, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(100), nullable=False, index=True)
    interface_name = Column(String(255), nullable=True)
    mode = Column(String(20), nullable=False, default="LIVE", index=True)  # LIVE | DEMO
    is_simulated = Column(Boolean, nullable=False, default=False)

    source_ip = Column(String(64), nullable=False, index=True)
    dest_ip = Column(String(64), nullable=False, index=True)
    src_port = Column(Integer, nullable=False, default=0)
    dst_port = Column(Integer, nullable=False, default=0, index=True)
    protocol = Column(String(30), nullable=False, index=True)

    packet_count = Column(Integer, nullable=False, default=1)
    byte_count = Column(Integer, nullable=False, default=0)
    duration_ms = Column(Float, nullable=False, default=0.0)
    flow_features = Column(JSON, nullable=True)
    ground_truth_label = Column(String(64), nullable=True)

    captured_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    anomalies = relationship("AnomalyDetection", back_populates="flow", cascade="all, delete-orphan")
    predictions = relationship("IntrusionPrediction", back_populates="flow", cascade="all, delete-orphan")


Index("ix_network_flows_mode_captured", NetworkFlow.mode, NetworkFlow.captured_at)


class PacketStatistic(Base):
    __tablename__ = "packet_statistics"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(100), nullable=False, index=True)
    interface_name = Column(String(255), nullable=True)
    mode = Column(String(20), nullable=False, default="LIVE", index=True)
    is_simulated = Column(Boolean, nullable=False, default=False)

    total_packets = Column(Integer, nullable=False, default=0)
    incoming_packets = Column(Integer, nullable=False, default=0)
    outgoing_packets = Column(Integer, nullable=False, default=0)
    total_flows = Column(Integer, nullable=False, default=0)
    active_connections = Column(Integer, nullable=False, default=0)
    suspicious_flows = Column(Integer, nullable=False, default=0)
    detected_attacks = Column(Integer, nullable=False, default=0)
    protocol_distribution = Column(JSON, nullable=True)

    recorded_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
