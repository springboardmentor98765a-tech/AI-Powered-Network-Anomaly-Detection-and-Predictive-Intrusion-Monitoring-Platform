from pathlib import Path
import tempfile
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas.network import DemoReplayRequest, FlowBatchIn, MonitoringStartRequest
from app.services.network_service import (
    get_traffic_analytics,
    ingest_flow_batch,
    replay_cicids2017_batch,
    sensor_state,
    sync_interfaces_to_db,
)
from app.utils.permissions import admin_or_analyst, any_authenticated_role
from network_sensor.feature_extractor import flow_to_feature_dict
from network_sensor.flow_extractor import aggregate_packets_to_flows, parse_pcap_file

router = APIRouter(
    prefix="/api/network",
    tags=["Network Monitoring"],
)


@router.get("/status")
def get_network_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    return sensor_state.snapshot(db)


@router.get("/interfaces")
def get_network_interfaces(
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    return sync_interfaces_to_db(db)


@router.post("/start")
def start_network_monitoring(
    data: MonitoringStartRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    try:
        sensor_state.start(
            mode=data.mode,
            interface_name=data.interface_name,
            capture_filter=data.capture_filter,
            duration_sec=data.duration_sec,
            batch_size=data.batch_size,
        )
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="MONITORING_STARTED",
            target_type="NETWORK_SENSOR",
            status="SUCCESS",
            details={"mode": data.mode, "interface": data.interface_name},
        )
    )
    db.commit()
    return sensor_state.snapshot(db)


@router.post("/stop")
def stop_network_monitoring(
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    sensor_state.stop()
    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="MONITORING_STOPPED",
            target_type="NETWORK_SENSOR",
            status="SUCCESS",
        )
    )
    db.commit()
    return sensor_state.snapshot(db)


@router.get("/traffic")
def get_network_traffic(
    mode: Optional[str] = Query(default=None, pattern="^(LIVE|DEMO|ALL)$"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    effective_mode = None if mode == "ALL" else mode
    return get_traffic_analytics(db, mode=effective_mode, limit=limit)


@router.post("/flows")
def ingest_network_flows(
    batch: FlowBatchIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    if not batch.flows:
        raise HTTPException(status_code=400, detail="Flow batch cannot be empty")
    return ingest_flow_batch(db, batch)


@router.post("/demo/replay")
def trigger_demo_replay(
    data: DemoReplayRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    try:
        result = replay_cicids2017_batch(
            db,
            batch_size=data.batch_size,
            category=data.category,
            cursor=sensor_state._demo_cursor,
        )
        sensor_state._demo_cursor += data.batch_size
        return result
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/pcap/analyze")
async def analyze_uploaded_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(admin_or_analyst),
):
    if not file.filename or not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Only .pcap or .pcapng files are supported")

    suffix = Path(file.filename).suffix
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        content = await file.read()
        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="PCAP file exceeds 25 MB limit")
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        packets = parse_pcap_file(tmp_path, max_packets=2000)
        if not packets:
            raise HTTPException(status_code=400, detail="No IPv4 packets found in PCAP file")
        flows, stats = aggregate_packets_to_flows(packets)
        flow_dicts = [flow_to_feature_dict(f) for f in flows]
        batch = FlowBatchIn(
            sensor_id="pcap-upload-analyzer",
            mode="LIVE",
            interface_name=file.filename,
            packet_stats=stats,
            flows=flow_dicts,
        )
        return ingest_flow_batch(db, batch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        tmp_path.unlink(missing_ok=True)
