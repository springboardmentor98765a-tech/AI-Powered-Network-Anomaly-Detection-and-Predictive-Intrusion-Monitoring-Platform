
from datetime import datetime, timezone
from typing import Optional

import bcrypt
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import insert, update
from sqlalchemy.orm import Session

from app.database import get_db
from app.monitoring.agent_models import AgentCommand, AgentDevice
from app.monitoring.db_models import CaptureSession, CapturedPacket


router = APIRouter(
    prefix="/monitoring/agent",
    tags=["Monitoring Agent"],
)

security = HTTPBearer(auto_error=False)


def get_authenticated_device(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
) -> AgentDevice:
    """Authenticate an agent using its registered device token."""

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Device token required.",
        )

    token = credentials.credentials

    devices = (
        db.query(AgentDevice)
        .filter(AgentDevice.revoked_at.is_(None))
        .all()
    )

    for device in devices:
        try:
            if bcrypt.checkpw(
                token.encode("utf-8"),
                device.token_hash.encode("utf-8"),
            ):
                return device
        except (ValueError, TypeError):
            continue

    raise HTTPException(
        status_code=401,
        detail="Invalid or revoked device token.",
    )


class AgentSessionRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=100)
    interface_name: str = Field(min_length=1, max_length=150)
    local_addresses: Optional[dict] = None


class AgentPacket(BaseModel):
    timestamp: float
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    transport: str = Field(max_length=10)
    protocol: str = Field(max_length=40)
    basis: str = Field(max_length=12)
    encrypted: bool = False
    length: int = Field(gt=0, le=10_000_000)
    direction: str = Field(max_length=24)
    tcp_flags: Optional[int] = Field(default=None, ge=0)
    stack: str = Field(default="", max_length=120)


class AgentPacketBatch(BaseModel):
    packets: list[AgentPacket] = Field(min_length=1, max_length=500)


class AgentCommandResult(BaseModel):
    status: str = Field(pattern="^(completed|failed)$")
    result: Optional[str] = Field(default=None, max_length=1000)


def update_device_heartbeat(device: AgentDevice):
    device.status = "online"
    device.last_seen = datetime.now(timezone.utc)


@router.post("/heartbeat")
def agent_heartbeat(
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    update_device_heartbeat(device)
    db.commit()

    return {
        "device_id": device.id,
        "status": "online",
        "last_seen": device.last_seen,
    }


@router.get("/commands/next")
def get_next_command(
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    """Claim the next pending command for this device."""

    command = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.device_id == device.id,
            AgentCommand.status == "pending",
        )
        .order_by(AgentCommand.created_at.asc())
        .with_for_update(skip_locked=True)
        .first()
    )

    update_device_heartbeat(device)

    if command is None:
        db.commit()
        return {"command": None}

    command.status = "claimed"
    command.claimed_at = datetime.now(timezone.utc)

    db.commit()

    return {
        "command": {
            "id": command.id,
            "command": command.command,
            "created_at": command.created_at,
        }
    }


@router.post("/commands/{command_id}/result")
def report_command_result(
    command_id: int,
    data: AgentCommandResult,
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    command = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.id == command_id,
            AgentCommand.device_id == device.id,
        )
        .first()
    )

    if command is None:
        raise HTTPException(status_code=404, detail="Command not found.")

    if command.status != "claimed":
        raise HTTPException(
            status_code=409,
            detail="Command is not awaiting a result.",
        )

    command.status = data.status
    command.result = data.result
    command.completed_at = datetime.now(timezone.utc)

    update_device_heartbeat(device)
    db.commit()

    return {
        "command_id": command.id,
        "status": command.status,
    }


@router.post("/sessions")
def create_agent_session(
    data: AgentSessionRequest,
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    if device.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Device access revoked.")

    session = CaptureSession(
        interface_id="local-agent",
        interface_name=f"{device.device_name} / {data.interface_name}"[:255],
        started_by=device.owner_user_id,
        agent_device_id=device.id,
        started_at=datetime.now(timezone.utc),
        status="running",
        local_addresses=data.local_addresses,
    )

    update_device_heartbeat(device)

    db.add(session)
    db.commit()
    db.refresh(session)

    return {
        "session_id": session.id,
        "device_id": device.id,
        "device_name": device.device_name,
        "status": session.status,
    }


@router.post("/sessions/{session_id}/packets")
def receive_agent_packets(
    session_id: int,
    data: AgentPacketBatch,
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    session = (
        db.query(CaptureSession)
        .filter(
            CaptureSession.id == session_id,
            CaptureSession.agent_device_id == device.id,
        )
        .first()
    )

    if session is None:
        raise HTTPException(
            status_code=404,
            detail="Capture session not found for this device.",
        )

    if session.status != "running":
        raise HTTPException(
            status_code=409,
            detail="Capture session is not running.",
        )

    rows = []

    for packet in data.packets:
        item = packet.model_dump()

        try:
            captured_at = datetime.fromtimestamp(
                item.pop("timestamp"),
                tz=timezone.utc,
            )
        except (ValueError, OverflowError, OSError):
            continue

        rows.append({
            "session_id": session_id,
            "captured_at": captured_at,
            **item,
        })

    if not rows:
        raise HTTPException(
            status_code=400,
            detail="No valid packets in batch.",
        )

    total_bytes = sum(row["length"] for row in rows)

    try:
        db.execute(insert(CapturedPacket), rows)

        db.execute(
            update(CaptureSession)
            .where(
                CaptureSession.id == session_id,
                CaptureSession.agent_device_id == device.id,
            )
            .values(
                packets_captured=CaptureSession.packets_captured + len(rows),
                packets_stored=CaptureSession.packets_stored + len(rows),
                bytes_total=CaptureSession.bytes_total + total_bytes,
            )
        )

        update_device_heartbeat(device)
        db.commit()

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Could not save packet batch.",
        )

    return {
        "session_id": session_id,
        "received": len(rows),
        "stored": len(rows),
    }


@router.post("/sessions/{session_id}/stop")
def stop_agent_session(
    session_id: int,
    device: AgentDevice = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    session = (
        db.query(CaptureSession)
        .filter(
            CaptureSession.id == session_id,
            CaptureSession.agent_device_id == device.id,
        )
        .first()
    )

    if session is None:
        raise HTTPException(
            status_code=404,
            detail="Capture session not found for this device.",
        )

    if session.status == "running":
        session.status = "stopped"
        session.stopped_at = datetime.now(timezone.utc)
        db.commit()

    update_device_heartbeat(device)
    db.commit()

    return {
        "session_id": session.id,
        "status": session.status,
        "packets_stored": session.packets_stored,
    }
