import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import delete, select

from app.config import settings
from app.database import SessionLocal
from app.monitoring.db_models import CapturedPacket

logger = logging.getLogger("netshield.retention")

CHUNK = 10_000


def purge_old_packets(hours: Optional[float] = None) -> int:
    """Delete saved packets older than `hours` (default: MONITOR_RETENTION_HOURS). Returns how many."""
    if hours is None:
        hours = settings.MONITOR_RETENTION_HOURS
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    removed = 0
    while True:
        db = SessionLocal()
        try:
            ids = (
                db.execute(
                    select(CapturedPacket.id)
                    .where(CapturedPacket.captured_at < cutoff)
                    .limit(CHUNK)
                )
                .scalars()
                .all()
            )
            if not ids:
                break
            db.execute(delete(CapturedPacket).where(CapturedPacket.id.in_(ids)))
            db.commit()
            removed += len(ids)
        finally:
            db.close()

    if removed:
        logger.info("Deleted %d packets older than %s hours", removed, hours)
    return removed