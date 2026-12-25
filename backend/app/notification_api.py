from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, func, update
from .database import get_db
from .models import SecurityNotification, NotificationPreference, Role
from .notification_service import preferences


class PreferenceRequest(BaseModel):
    threat_alerts: bool = True
    escalations: bool = True
    incident_updates: bool = True
    minimum_priority: Literal["P1", "P2", "P3", "P4"] = "P2"


def build_notification_router(current_user):
    router = APIRouter(prefix="/notifications", tags=["Security Notifications"])
    def authorized(user=Depends(current_user)):
        if user.role not in (Role.SECURITY_ANALYST, Role.SOC_TEAM, Role.ADMINISTRATOR, Role.ENTERPRISE):
            raise HTTPException(403, "Notification access denied.")
        return user

    @router.get("")
    def listing(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                unread_only: bool = False, user=Depends(authorized), db=Depends(get_db)):
        if user.role != Role.ADMINISTRATOR:
            return dict(page=page, page_size=page_size, total_records=0, total_pages=0, unread_count=0, records=[])
        own = SecurityNotification.user_id == user.id
        unread = SecurityNotification.read_at.is_(None)
        filters = [own] + ([unread] if unread_only else [])
        total = db.scalar(select(func.count(SecurityNotification.id)).where(*filters))
        rows = db.scalars(select(SecurityNotification).where(*filters).order_by(
            SecurityNotification.id.desc()).offset((page-1)*page_size).limit(page_size)).all()
        return dict(page=page, page_size=page_size, total_records=total,
                    total_pages=(total+page_size-1)//page_size,
                    unread_count=db.scalar(select(func.count(SecurityNotification.id)).where(own, unread)),
                    records=[{k: getattr(r,k) for k in ("id", "event_type", "title", "message", "priority", "alert_id", "incident_id", "created_at", "read_at")} for r in rows])

    @router.get("/preferences")
    def get_preferences(user=Depends(authorized), db=Depends(get_db)):
        return preferences(db, user.id)

    @router.put("/preferences")
    def save_preferences(data: PreferenceRequest, user=Depends(authorized), db=Depends(get_db)):
        row = db.get(NotificationPreference, user.id)
        if row is None:
            row = NotificationPreference(user_id=user.id)
            db.add(row)
        for k,v in data.model_dump().items():
            setattr(row,k,v)
        db.commit()
        return preferences(db,user.id)

    @router.patch("/read-all")
    def read_all(user=Depends(authorized), db=Depends(get_db)):
        if user.role != Role.ADMINISTRATOR: raise HTTPException(403, "Legacy notifications restricted.")
        result = db.execute(update(SecurityNotification).where(SecurityNotification.user_id == user.id,
            SecurityNotification.read_at.is_(None)).values(read_at=datetime.now(timezone.utc)))
        db.commit()
        return {"updated": result.rowcount}

    @router.patch("/{notification_id}/read")
    def read_one(notification_id: int, user=Depends(authorized), db=Depends(get_db)):
        if user.role != Role.ADMINISTRATOR: raise HTTPException(403, "Legacy notifications restricted.")
        row = db.scalar(select(SecurityNotification).where(SecurityNotification.id == notification_id,
            SecurityNotification.user_id == user.id))
        if row is None:
            raise HTTPException(404, "Notification not found.")
        if row.read_at is None:
            row.read_at = datetime.now(timezone.utc)
        db.commit()
        return {"id": notification_id, "read": True}
    return router
