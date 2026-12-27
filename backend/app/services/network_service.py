"""Network Monitoring Service for Live TShark Capture & CICIDS2017 Demo Mode.

Strictly separates:
  - LIVE monitoring mode (real Wireshark/TShark packet metadata)
  - DEMO demonstration mode (real CICIDS2017 held-out test records, explicitly labeled)
"""

from __future__ import annotations

import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from network_sensor.feature_extractor import flow_to_feature_dict
from network_sensor.flow_extractor import aggregate_packets_to_flows, capture_live_packets_tshark
from network_sensor.interface_manager import list_network_interfaces
from app.database import SessionLocal
from app.models import NetworkFlow, NetworkInterface, PacketStatistic
from app.schemas.network import FlowBatchIn
from app.services.anomaly_service import detect_and_store_anomaly, format_anomaly_row
from app.services.intrusion_service import predict_and_store_intrusion
from app.services.ws_manager import ws_manager

DEMO_SAMPLES_PATH = Path(
    os.getenv("DEMO_SAMPLES_PATH", str(ROOT_DIR / "ml_engine" / "data" / "processed" / "demo_test_samples.csv"))
)


class SensorRuntimeState:
    """In-memory controller for background monitoring loops (DEMO or LIVE)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.status: str = "Disconnected"  # Disconnected | Connected | Capturing | Processing
        self.mode: str = "DEMO"  # DEMO | LIVE
        self.active_interface: Optional[str] = None
        self.capture_filter: str = "ip"
        self.last_error: Optional[str] = None
        self.running: bool = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._demo_cursor: int = 0

    def snapshot(self, db: Session) -> Dict[str, Any]:
        iface_info = list_network_interfaces()
        latest_stat = db.query(PacketStatistic).order_by(desc(PacketStatistic.recorded_at)).first()
        total_flows = db.query(NetworkFlow).count()
        live_flows = db.query(NetworkFlow).filter(NetworkFlow.mode == "LIVE").count()
        demo_flows = db.query(NetworkFlow).filter(NetworkFlow.mode == "DEMO").count()

        return {
            "status": self.status,
            "running": self.running,
            "mode": self.mode,
            "is_simulated": self.mode == "DEMO",
            "active_interface": self.active_interface,
            "capture_filter": self.capture_filter,
            "tshark_available": iface_info["tshark_available"],
            "tshark_path": iface_info["tshark_path"],
            "demo_dataset_ready": DEMO_SAMPLES_PATH.exists(),
            "last_error": self.last_error,
            "counts": {
                "total_flows": total_flows,
                "live_flows": live_flows,
                "demo_flows": demo_flows,
            },
            "latest_stats": (
                {
                    "total_packets": latest_stat.total_packets,
                    "incoming_packets": latest_stat.incoming_packets,
                    "outgoing_packets": latest_stat.outgoing_packets,
                    "total_flows": latest_stat.total_flows,
                    "active_connections": latest_stat.active_connections,
                    "suspicious_flows": latest_stat.suspicious_flows,
                    "detected_attacks": latest_stat.detected_attacks,
                    "protocol_distribution": latest_stat.protocol_distribution or {},
                    "mode": latest_stat.mode,
                    "is_simulated": latest_stat.is_simulated,
                    "recorded_at": latest_stat.recorded_at.isoformat() if latest_stat.recorded_at else None,
                }
                if latest_stat
                else None
            ),
        }

    def start(self, mode: str, interface_name: Optional[str], capture_filter: str, duration_sec: int, batch_size: int) -> None:
        with self.lock:
            if self.running:
                self.stop()

            if mode == "LIVE":
                iface_info = list_network_interfaces()
                if not iface_info["tshark_available"]:
                    raise RuntimeError(
                        "TShark is not installed on this host. Install Wireshark/TShark for Live Monitoring, "
                        "or switch to Dataset Demonstration Mode."
                    )
                if not interface_name:
                    raise ValueError("An authorized network interface must be selected for Live Monitoring.")

            if mode == "DEMO" and not DEMO_SAMPLES_PATH.exists():
                raise RuntimeError(
                    "CICIDS2017 demo dataset samples have not been generated yet. Run ML preprocessing first."
                )

            self.mode = mode
            self.active_interface = interface_name or ("CICIDS2017-Test-Stream" if mode == "DEMO" else None)
            self.capture_filter = capture_filter
            self.last_error = None
            self.running = True
            self.status = "Capturing" if mode == "LIVE" else "Connected"
            self._stop_event.clear()

            target = self._run_live_loop if mode == "LIVE" else self._run_demo_loop
            self._thread = threading.Thread(
                target=target,
                args=(duration_sec, batch_size),
                daemon=True,
            )
            self._thread.start()

        ws_manager.broadcast_sync("sensor_status", {"status": self.status, "mode": self.mode, "running": True})

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False
        self.status = "Disconnected"
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        ws_manager.broadcast_sync("sensor_status", {"status": self.status, "mode": self.mode, "running": False})

    def _run_live_loop(self, duration_sec: int, _batch_size: int) -> None:
        while not self._stop_event.is_set():
            db = SessionLocal()
            try:
                self.status = "Capturing"
                ws_manager.broadcast_sync("sensor_status", {"status": self.status, "mode": "LIVE", "running": True})
                packets = capture_live_packets_tshark(
                    interface=self.active_interface or "",
                    duration_sec=duration_sec,
                    max_packets=500,
                    bpf_filter=self.capture_filter,
                )
                self.status = "Processing"
                flows, stats = aggregate_packets_to_flows(packets)
                flow_dicts = [flow_to_feature_dict(f) for f in flows]
                batch = FlowBatchIn(
                    sensor_id="local-tshark-sensor-01",
                    mode="LIVE",
                    interface_name=self.active_interface,
                    packet_stats=stats,
                    flows=flow_dicts,
                )
                ingest_flow_batch(db, batch)
                self.status = "Connected"
            except Exception as exc:
                self.last_error = str(exc)
                self.status = "Disconnected"
                self.running = False
                ws_manager.broadcast_sync("sensor_error", {"error": str(exc)})
                break
            finally:
                db.close()

            if self._stop_event.wait(1.0):
                break

    def _run_demo_loop(self, _duration_sec: int, batch_size: int) -> None:
        while not self._stop_event.is_set():
            db = SessionLocal()
            try:
                self.status = "Processing"
                replay_cicids2017_batch(db, batch_size=batch_size, cursor=self._demo_cursor)
                self._demo_cursor += batch_size
                self.status = "Connected"
            except Exception as exc:
                self.last_error = str(exc)
                self.status = "Disconnected"
                self.running = False
                break
            finally:
                db.close()

            if self._stop_event.wait(4.0):
                break


sensor_state = SensorRuntimeState()


def sync_interfaces_to_db(db: Session) -> Dict[str, Any]:
    """Discover real OS/TShark interfaces and synchronize metadata into network_interfaces."""
    info = list_network_interfaces()
    for iface in info["interfaces"]:
        row = db.query(NetworkInterface).filter(NetworkInterface.name == iface["name"]).first()
        if not row:
            row = NetworkInterface(
                name=iface["name"],
                friendly_name=iface["friendly_name"],
                source=iface["source"],
                ip_address=iface.get("ip_address"),
                is_up=iface.get("is_up", True),
                tshark_available=info["tshark_available"],
            )
            db.add(row)
        else:
            row.friendly_name = iface["friendly_name"]
            row.source = iface["source"]
            row.ip_address = iface.get("ip_address")
            row.is_up = iface.get("is_up", True)
            row.tshark_available = info["tshark_available"]
    db.commit()
    return info


def ingest_flow_batch(db: Session, batch: FlowBatchIn) -> Dict[str, Any]:
    """Persist a batch of network flows and packet statistics, running Anomaly Detection on each flow."""
    is_sim = batch.mode == "DEMO"
    created_anomalies: List[Dict[str, Any]] = []
    suspicious_count = 0
    anomalous_count = 0
    protocol_dist: Dict[str, int] = {}
    total_packets = 0

    for item in batch.flows:
        total_packets += item.packet_count
        protocol_dist[item.protocol] = protocol_dist.get(item.protocol, 0) + item.packet_count

        flow_row = NetworkFlow(
            sensor_id=batch.sensor_id,
            interface_name=batch.interface_name,
            mode=batch.mode,
            is_simulated=is_sim,
            source_ip=item.source_ip,
            dest_ip=item.dest_ip,
            src_port=item.src_port,
            dst_port=item.dst_port,
            protocol=item.protocol,
            packet_count=item.packet_count,
            byte_count=item.byte_count,
            duration_ms=item.duration_ms,
            flow_features=item.features,
            ground_truth_label=item.ground_truth_label if is_sim else None,
        )
        db.add(flow_row)
        db.flush()

        use_full = is_sim and len(item.features) >= 60
        det = detect_and_store_anomaly(db, flow_row, item.features, use_full_features=use_full)
        pred_row, alert_row, _ = predict_and_store_intrusion(
            db,
            flow_row,
            item.features,
            anomaly_record=det,
            use_full_features=use_full,
            create_alert=True,
        )
        if det.classification == "SUSPICIOUS":
            suspicious_count += 1
        elif det.classification == "ANOMALOUS" or pred_row.predicted_class == "ATTACK":
            anomalous_count += 1

        if det.classification != "NORMAL":
            created_anomalies.append(format_anomaly_row(det, flow_row))

    p_stats = batch.packet_stats
    stat_row = PacketStatistic(
        sensor_id=batch.sensor_id,
        interface_name=batch.interface_name,
        mode=batch.mode,
        is_simulated=is_sim,
        total_packets=p_stats.total_packets if p_stats else total_packets,
        incoming_packets=p_stats.incoming_packets if p_stats else total_packets // 2,
        outgoing_packets=p_stats.outgoing_packets if p_stats else (total_packets - total_packets // 2),
        total_flows=p_stats.total_flows if p_stats else len(batch.flows),
        active_connections=p_stats.active_connections if p_stats else len(batch.flows),
        suspicious_flows=suspicious_count,
        detected_attacks=anomalous_count,
        protocol_distribution=(p_stats.protocol_distribution if p_stats and p_stats.protocol_distribution else protocol_dist),
    )
    db.add(stat_row)
    db.commit()

    result_summary = {
        "mode": batch.mode,
        "is_simulated": is_sim,
        "flows_ingested": len(batch.flows),
        "suspicious_flows": suspicious_count,
        "anomalous_flows": anomalous_count,
        "anomalies": created_anomalies[:10],
    }

    ws_manager.broadcast_sync("traffic_update", result_summary)
    return result_summary


def replay_cicids2017_batch(
    db: Session,
    batch_size: int = 20,
    category: Optional[str] = None,
    cursor: int = 0,
) -> Dict[str, Any]:
    """Explicitly labeled Dataset Demonstration Mode using real CICIDS2017 test split records."""
    if not DEMO_SAMPLES_PATH.exists():
        raise FileNotFoundError(
            "CICIDS2017 demo_test_samples.csv not found. Run ml_engine/preprocessing/preprocess_cicids2017.py first."
        )

    df = pd.read_csv(DEMO_SAMPLES_PATH)
    if category and category != "ALL":
        filtered = df[df["Label"] == category]
        if not filtered.empty:
            df = filtered

    if df.empty:
        raise ValueError("No matching CICIDS2017 test records available.")

    start = cursor % len(df)
    indices = [(start + i) % len(df) for i in range(min(batch_size, len(df)))]
    batch_df = df.iloc[indices]

    # Deterministic synthetic IP mapping for visualization of anonymized CICIDS2017 CSV rows
    # (CICIDS2017 public CSVs omit raw source/dest IP addresses in standard ML feature columns)
    flows_in = []
    proto_counts: Dict[str, int] = {}
    total_pkts = 0

    for row_idx, row in batch_df.iterrows():
        label = str(row["Label"])
        dst_port = int(row.get("Destination Port", 80))
        fwd_pkts = max(1, int(row.get("Total Fwd Packets", 1)))
        bwd_pkts = max(0, int(row.get("Total Backward Packets", 0)))
        pkt_count = fwd_pkts + bwd_pkts
        byte_count = int(
            max(0.0, float(row.get("Total Length of Fwd Packets", 0)) + float(row.get("Total Length of Bwd Packets", 0)))
        )
        duration_ms = round(max(0.0, float(row.get("Flow Duration", 0)) / 1000.0), 3)

        if dst_port == 53:
            proto = "DNS"
        elif dst_port in (80, 443, 8080):
            proto = "HTTP"
        elif dst_port == 22:
            proto = "SSH"
        elif dst_port == 21:
            proto = "FTP"
        else:
            proto = "TCP"

        total_pkts += pkt_count
        proto_counts[proto] = proto_counts.get(proto, 0) + pkt_count

        src_octet = 100 + (int(row_idx) % 120) if label != "BENIGN" else 10 + (int(row_idx) % 40)
        src_ip = f"198.51.100.{src_octet}" if label != "BENIGN" else f"10.0.1.{src_octet}"
        dst_ip = f"10.0.0.{(dst_port % 25) + 1}"

        features = {col: float(row[col]) for col in df.columns if col != "Label"}

        flows_in.append(
            {
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "src_port": 40000 + (int(row_idx) % 20000),
                "dst_port": dst_port,
                "protocol": proto,
                "packet_count": pkt_count,
                "byte_count": byte_count,
                "duration_ms": duration_ms,
                "ground_truth_label": label,
                "features": features,
            }
        )

    batch = FlowBatchIn(
        sensor_id="cicids2017-demo-replay",
        mode="DEMO",
        interface_name="CICIDS2017-HeldOut-TestSplit",
        packet_stats={
            "total_packets": total_pkts,
            "incoming_packets": int(total_pkts * 0.58),
            "outgoing_packets": int(total_pkts * 0.42),
            "total_flows": len(flows_in),
            "active_connections": len(flows_in),
            "protocol_distribution": proto_counts,
        },
        flows=flows_in,
    )
    return ingest_flow_batch(db, batch)


def get_traffic_analytics(db: Session, mode: Optional[str] = None, limit: int = 50) -> Dict[str, Any]:
    """Query aggregated network monitoring metrics, top IPs, protocols, and recent flows."""
    flow_q = db.query(NetworkFlow)
    stat_q = db.query(PacketStatistic)
    if mode and mode in ("LIVE", "DEMO"):
        flow_q = flow_q.filter(NetworkFlow.mode == mode)
        stat_q = stat_q.filter(PacketStatistic.mode == mode)

    recent_flows = flow_q.order_by(desc(NetworkFlow.captured_at), desc(NetworkFlow.id)).limit(limit).all()

    totals = stat_q.with_entities(
        func.coalesce(func.sum(PacketStatistic.total_packets), 0),
        func.coalesce(func.sum(PacketStatistic.incoming_packets), 0),
        func.coalesce(func.sum(PacketStatistic.outgoing_packets), 0),
        func.coalesce(func.sum(PacketStatistic.suspicious_flows), 0),
        func.coalesce(func.sum(PacketStatistic.detected_attacks), 0),
    ).first()

    latest_stat = stat_q.order_by(desc(PacketStatistic.recorded_at), desc(PacketStatistic.id)).first()

    proto_rows = (
        flow_q.with_entities(NetworkFlow.protocol, func.sum(NetworkFlow.packet_count))
        .group_by(NetworkFlow.protocol)
        .all()
    )
    protocol_distribution = [
        {"protocol": proto, "packets": int(cnt or 0)} for proto, cnt in proto_rows
    ]

    top_src = (
        flow_q.with_entities(
            NetworkFlow.source_ip,
            func.count(NetworkFlow.id).label("flows"),
            func.sum(NetworkFlow.packet_count).label("packets"),
            func.sum(NetworkFlow.byte_count).label("bytes"),
        )
        .group_by(NetworkFlow.source_ip)
        .order_by(desc("packets"))
        .limit(7)
        .all()
    )

    top_dst = (
        flow_q.with_entities(
            NetworkFlow.dest_ip,
            func.count(NetworkFlow.id).label("flows"),
            func.sum(NetworkFlow.packet_count).label("packets"),
            func.sum(NetworkFlow.byte_count).label("bytes"),
        )
        .group_by(NetworkFlow.dest_ip)
        .order_by(desc("packets"))
        .limit(7)
        .all()
    )

    recent_stats = stat_q.order_by(desc(PacketStatistic.recorded_at), desc(PacketStatistic.id)).limit(20).all()
    traffic_trend = [
        {
            "time": s.recorded_at.strftime("%H:%M:%S") if s.recorded_at else "",
            "total_packets": s.total_packets,
            "incoming": s.incoming_packets,
            "outgoing": s.outgoing_packets,
            "anomalies": s.detected_attacks,
            "suspicious": s.suspicious_flows,
            "mode": s.mode,
        }
        for s in reversed(recent_stats)
    ]

    return {
        "summary": {
            "total_packets": int(totals[0] or 0),
            "incoming_packets": int(totals[1] or 0),
            "outgoing_packets": int(totals[2] or 0),
            "total_flows": flow_q.count(),
            "active_connections": latest_stat.active_connections if latest_stat else 0,
            "suspicious_flows": int(totals[3] or 0),
            "detected_anomalies": int(totals[4] or 0),
        },
        "protocol_distribution": protocol_distribution,
        "top_source_ips": [
            {"ip": ip, "flows": int(f), "packets": int(p or 0), "bytes": int(b or 0)}
            for ip, f, p, b in top_src
        ],
        "top_dest_ips": [
            {"ip": ip, "flows": int(f), "packets": int(p or 0), "bytes": int(b or 0)}
            for ip, f, p, b in top_dst
        ],
        "traffic_trend": traffic_trend,
        "recent_flows": [
            {
                "id": f.id,
                "mode": f.mode,
                "is_simulated": f.is_simulated,
                "source_ip": f.source_ip,
                "dest_ip": f.dest_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "packet_count": f.packet_count,
                "byte_count": f.byte_count,
                "duration_ms": f.duration_ms,
                "ground_truth_label": f.ground_truth_label,
                "captured_at": f.captured_at.isoformat() if f.captured_at else None,
            }
            for f in recent_flows
        ],
    }
