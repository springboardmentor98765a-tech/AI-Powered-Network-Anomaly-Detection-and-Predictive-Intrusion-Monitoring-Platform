import secrets
import uuid
from datetime import datetime, timezone
from typing import Literal

import bcrypt
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_roles
from app.models import User
from app.monitoring.agent_models import AgentCommand, AgentDevice


router = APIRouter(
    prefix="/monitoring/devices",
    tags=["Monitoring Devices"],
)

device_access = require_roles("administrator", "security_analyst")


class DeviceRegistrationRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=100)
    hostname: str = Field(min_length=1, max_length=150)
    platform: str = Field(min_length=1, max_length=100)
    agent_version: str | None = Field(default=None, max_length=30)


class DeviceCommandRequest(BaseModel):
    command: Literal["start", "stop"]


def is_administrator(user: User) -> bool:
    return any(
        role.role_name == "administrator"
        for role in user.roles
    )


def can_manage_device(device: AgentDevice, user: User) -> bool:
    return (
        is_administrator(user)
        or device.owner_user_id == user.id
    )


@router.post("/register")
def register_device(
    data: DeviceRegistrationRequest,
    user: User = Depends(device_access),
    db: Session = Depends(get_db),
):
    # Generate a unique identifier and a one-time device token.
    device_token = secrets.token_urlsafe(32)

    token_hash = bcrypt.hashpw(
        device_token.encode("utf-8"),
        bcrypt.gensalt(),
    ).decode("utf-8")

    device = AgentDevice(
        device_key=str(uuid.uuid4()),
        owner_user_id=user.id,
        device_name=data.device_name.strip(),
        hostname=data.hostname.strip(),
        platform=data.platform.strip(),
        agent_version=data.agent_version,
        token_hash=token_hash,
        status="offline",
        registered_at=datetime.now(timezone.utc),
    )

    db.add(device)
    db.commit()
    db.refresh(device)

    # The raw token is returned only once.
    return {
        "message": "Device registered successfully",
        "device": {
            "id": device.id,
            "device_key": device.device_key,
            "device_name": device.device_name,
            "hostname": device.hostname,
            "platform": device.platform,
            "status": device.status,
        },
        "device_token": device_token,
        "warning": "Save this token securely. It will not be shown again.",
    }


@router.get("")
def list_devices(
    user: User = Depends(device_access),
    db: Session = Depends(get_db),
):
    query = db.query(AgentDevice)

    if not is_administrator(user):
        query = query.filter(
            AgentDevice.owner_user_id == user.id
        )

    devices = query.order_by(
        AgentDevice.registered_at.desc()
    ).all()

    return {
        "devices": [
            {
                "id": device.id,
                "device_name": device.device_name,
                "hostname": device.hostname,
                "platform": device.platform,
                "agent_version": device.agent_version,
                "status": device.status,
                "last_seen": device.last_seen,
                "registered_at": device.registered_at,
                "revoked": device.revoked_at is not None,
            }
            for device in devices
        ]
    }


@router.post("/{device_id}/revoke")
def revoke_device(
    device_id: int,
    user: User = Depends(device_access),
    db: Session = Depends(get_db),
):
    device = (
        db.query(AgentDevice)
        .filter(AgentDevice.id == device_id)
        .first()
    )

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if not can_manage_device(device, user):
        raise HTTPException(
            status_code=403,
            detail="Not allowed to manage this device",
        )

    if device.revoked_at is None:
        device.revoked_at = datetime.now(timezone.utc)
        device.status = "offline"

        db.query(AgentCommand).filter(
            AgentCommand.device_id == device.id,
            AgentCommand.status.in_(["pending", "claimed"]),
        ).update(
            {
                "status": "failed",
                "result": "Device access revoked",
            },
            synchronize_session=False,
        )

        db.commit()

    return {
        "message": "Device access revoked",
        "device_id": device.id,
        "status": device.status,
    }


@router.post("/{device_id}/commands")
def create_device_command(
    device_id: int,
    data: DeviceCommandRequest,
    user: User = Depends(device_access),
    db: Session = Depends(get_db),
):
    device = (
        db.query(AgentDevice)
        .filter(AgentDevice.id == device_id)
        .first()
    )

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if not can_manage_device(device, user):
        raise HTTPException(
            status_code=403,
            detail="Not allowed to manage this device",
        )

    if device.revoked_at is not None:
        raise HTTPException(
            status_code=409,
            detail="Device access has been revoked",
        )

    command = AgentCommand(
        device_id=device.id,
        command=data.command,
        status="pending",
        requested_by=user.id,
        created_at=datetime.now(timezone.utc),
    )

    db.add(command)
    db.commit()
    db.refresh(command)

    return {
        "message": f"{data.command.capitalize()} command queued",
        "command_id": command.id,
        "device_id": device.id,
        "command": command.command,
        "status": command.status,
    }