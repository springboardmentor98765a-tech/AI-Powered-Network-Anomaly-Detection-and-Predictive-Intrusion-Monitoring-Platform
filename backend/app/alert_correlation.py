import hashlib
import json

from datetime import datetime, timezone, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import SecurityAlert, AlertStatus, AlertSource


CORRELATION_POLICY_VERSION = "1.0.0"

CORRELATION_WINDOW_MINUTES = 15


def generate_correlation_key(
    source: AlertSource,
    attack_type: str,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    destination_port: int | None = None,
    protocol: str | None = None
):

    # Do not correlate unrelated events when
    # network identity information is unavailable.

    if not source_ip or not destination_ip:

        return None

    correlation_data = {
        "source": source.value,
        "attack_type": attack_type.strip().lower(),
        "source_ip": source_ip.strip(),
        "destination_ip": destination_ip.strip(),
        "destination_port": destination_port,
        "protocol": protocol
    }

    serialized = json.dumps(
        correlation_data,
        sort_keys=True
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def find_correlated_alert(
    db: Session,
    correlation_key: str | None
):

    if correlation_key is None:

        return None

    cutoff = datetime.now(timezone.utc) - timedelta(
        minutes=CORRELATION_WINDOW_MINUTES
    )

    statement = (
        select(SecurityAlert)
        .where(
            SecurityAlert.correlation_key == correlation_key,

            SecurityAlert.status.in_([
                AlertStatus.NEW,
                AlertStatus.ACKNOWLEDGED,
                AlertStatus.INVESTIGATING
            ]),

            SecurityAlert.last_seen_at >= cutoff
        )
        .order_by(
            SecurityAlert.last_seen_at.desc(),
            SecurityAlert.id.desc()
        )
        .limit(1)
        .with_for_update()
    )

    return db.scalar(statement)