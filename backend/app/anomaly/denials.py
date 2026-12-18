import logging
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from fastapi import Request
from sqlalchemy import delete, desc, func, select
from sqlalchemy.orm import Session

from app import models
from app.anomaly.db_models import AccessDenial as A
from app.anomaly.new_ips import check_hours
from app.monitoring import db_models as _monitoring_models  # noqa: F401  (registers tables)

from app.anomaly.db_models import AccessDenial

logger = logging.getLogger(__name__)

FLOOD_LIMIT = 100          # max stored rows per user + endpoint ...
FLOOD_WINDOW_MINUTES = 10  # ... in this many minutes
KEEP_DAYS = 30
MAX_ROWS = 200


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def record_denial(
    db: Session,
    user_id: Optional[int],
    user_roles: Iterable[str],
    request: Request,
    required_roles: Iterable[str],
) -> bool:
    """
    Save one role-based denial. Returns True if a row was saved.
    This must NEVER raise: the caller is about to send a 403 and that must still happen.
    """
    try:
        endpoint = request.url.path[:255]            # path only, never the query string
        recent = db.execute(
            select(func.count()).select_from(A).where(
                A.user_id == user_id,
                A.endpoint == endpoint,
                A.occurred_at >= _now() - timedelta(minutes=FLOOD_WINDOW_MINUTES),
            )
        ).scalar_one()
        if recent >= FLOOD_LIMIT:
            return False

        db.add(
            AccessDenial(
                user_id=user_id,
                user_role=", ".join(sorted(user_roles))[:100] or None,
                client_ip=(request.client.host if request.client else None),
                endpoint=endpoint,
                method=request.method[:10],
                required_roles=", ".join(sorted(required_roles))[:255] or None,
            )
        )
        db.commit()
        return True
    except Exception:
        db.rollback()
        logger.exception("Could not record access denial")
        return False


def purge_old_denials(db: Session) -> int:
    result = db.execute(delete(A).where(A.occurred_at < _now() - timedelta(days=KEEP_DAYS)))
    db.commit()
    return result.rowcount or 0


def access_attempts(db: Session, hours: int = 1) -> dict:
    """The 'Unauthorized access attempts' table, grouped by user, IP and endpoint."""
    check_hours(hours)
    since = _now() - timedelta(hours=hours)

    rows = db.execute(
        select(
            A.user_id, A.client_ip, A.endpoint,
            func.count().label("attempts"),
            func.max(A.occurred_at).label("last_attempt"),
            func.max(A.user_role).label("user_role"),
            func.max(A.required_roles).label("required_roles"),
        )
        .where(A.occurred_at >= since)
        .group_by(A.user_id, A.client_ip, A.endpoint)
        .order_by(desc("last_attempt"))
        .limit(MAX_ROWS)
    ).all()

    ids = {r.user_id for r in rows if r.user_id is not None}
    names = {}
    if ids:
        for u in db.execute(select(models.User).where(models.User.id.in_(ids))).scalars():
            names[u.id] = getattr(u, "username", None) or getattr(u, "email", None)

    items = [
        {
            "actor_id": r.user_id,
            "actor_name": names.get(r.user_id),
            "actor_role": r.user_role,
            "client_ip": r.client_ip,
            "protected_endpoint": r.endpoint,
            "attempts": int(r.attempts),
            "required_roles": r.required_roles,
            "last_attempt": _aware(r.last_attempt).isoformat(),
            "likely_mistake": int(r.attempts) == 1,
        }
        for r in rows
    ]
    return {
        "window_hours": hours,
        "count": len(items),
        "items": items,
        "note": (
            "These are role-based authorization denials. Explicit per-data security-clearance "
            "levels are not defined in the user model, so roles are used instead."
        ),
    }