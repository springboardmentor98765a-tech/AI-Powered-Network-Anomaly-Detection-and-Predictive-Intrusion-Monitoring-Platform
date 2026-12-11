# ==========================================
# NETSHIELD AI - ML THREAT ALERT SERVICE
# ==========================================

from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from .models import (
    SecurityAlert,
    AlertSource,
    AlertSeverity,
    AlertStatus
)

from .ml_alert_policy import evaluate_ml_alert
from .risk_service import apply_alert_risk

from .alert_correlation import (
    generate_correlation_key,
    find_correlated_alert
)

from .alert_escalation import escalate_correlated_alert
from .incident_risk_service import synchronize_linked_incidents
from .notification_service import notify_alert, notify_incident
from .models import SecurityIncident

from .alert_event_service import (
    find_alert_event,
    record_alert_event
)


def create_ml_alert(
    db: Session,
    prediction: dict,
    source_reference: str,
    source: AlertSource,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    destination_port: int | None = None,
    protocol: str | None = None,
    flow_duration: float | None = None,
    asset_criticality: str = "UNKNOWN"
):

    source_reference = source_reference.strip()

    if not source_reference or len(source_reference) > 255:

        raise ValueError("Invalid source reference.")

    if not isinstance(source, AlertSource):

        raise ValueError("Invalid alert source.")

    # ==========================================
    # EVALUATE ML ALERT POLICY
    # ==========================================

    policy = evaluate_ml_alert(
        prediction=prediction,
        asset_criticality=asset_criticality
    )

    if not policy["should_generate_alert"]:

        return {
            "alert_created": False,
            "duplicate": False,
            "correlated": False,
            "alert_id": None,
            "reason": policy["reason"]
        }

    # ==========================================
    # PREPARE CORRELATION KEY
    # ==========================================

    attack_type = policy["attack_type"]

    if attack_type.strip().lower() == "benign":

        attack_type = "Suspicious"

    correlation_key = generate_correlation_key(
        source=source,
        attack_type=attack_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=protocol
    )

    # ==========================================
    # CONCURRENT EVENT PROTECTION - POSTGRESQL
    # ==========================================

    if db.get_bind().dialect.name == "postgresql":

        lock_keys = [
            f"event:{source.value}:{source_reference}"
        ]

        if correlation_key:

            lock_keys.append(
                f"correlation:{correlation_key}"
            )

        for lock_key in sorted(lock_keys):

            db.execute(
                text(
                    "SELECT pg_advisory_xact_lock("
                    "hashtextextended(:lock_key, 0))"
                ),
                {"lock_key": lock_key}
            )

    # ==========================================
    # CHECK INDIVIDUAL EVENT DUPLICATION
    # ==========================================

    existing_event = find_alert_event(
        db=db,
        source=source,
        source_reference=source_reference
    )

    if existing_event is not None:

        return {
            "alert_created": False,
            "duplicate": True,
            "correlated": False,
            "alert_id": existing_event.alert_id,
            "reason": "Alert already exists for this event."
        }

    # ==========================================
    # CHECK EXISTING LEGACY ALERT REFERENCES
    # ==========================================

    statement = select(SecurityAlert).where(
        SecurityAlert.source == source,
        SecurityAlert.source_reference == source_reference
    )

    existing_alert = db.scalar(statement)

    if existing_alert is not None:

        return {
            "alert_created": False,
            "duplicate": True,
            "correlated": False,
            "alert_id": existing_alert.id,
            "reason": "Alert already exists for this event."
        }

    # ==========================================
    # FIND RELATED ACTIVE ALERT
    # ==========================================

    try:

        with db.begin_nested():

            correlated_alert = find_correlated_alert(
                db=db,
                correlation_key=correlation_key
            )

            if correlated_alert is not None:

                # Preserve strongest asset criticality

                asset_rank = {
                    "UNKNOWN": 0,
                    "LOW": 1,
                    "MEDIUM": 2,
                    "HIGH": 3,
                    "CRITICAL": 4
                }

                current_asset = (
                    correlated_alert.asset_criticality
                    or "UNKNOWN"
                )

                incoming_asset = asset_criticality.upper()

                if (
                    asset_rank[incoming_asset]
                    > asset_rank[current_asset]
                ):

                    correlated_alert.asset_criticality = (
                        incoming_asset
                    )

                escalation = escalate_correlated_alert(
                    alert=correlated_alert,
                    confidence=policy["confidence"],
                    is_anomaly=policy["is_anomaly"]
                )

                correlated_alert.severity = AlertSeverity(
                    correlated_alert.risk_level
                )

                db.flush()

                incident_sync = synchronize_linked_incidents(
                    db=db,
                    alert_id=correlated_alert.id
                )

                event_type = (
                    "ESCALATED"
                    if escalation["priority_escalated"]
                    else "CORRELATED"
                )

                record_alert_event(
                    db=db,
                    alert=correlated_alert,
                    source_reference=source_reference,
                    event_type=event_type,
                    confidence=policy["confidence"],
                    is_anomaly=policy["is_anomaly"]
                )

                if escalation["priority_escalated"]:
                    notify_alert(db, correlated_alert, escalated=True)
                for item in incident_sync["records"]:
                    if item.get("priority_escalated"):
                        notify_incident(db, db.get(SecurityIncident, item["incident_id"]), "INCIDENT_ESCALATED")

                return {
                    **escalation,
                    "alert_created": False,
                    "duplicate": False,
                    "correlated": True,
                    "attack_type": correlated_alert.attack_type,
                    "incident_synchronization": incident_sync,
                    "reason": (
                        "Related threat event correlated "
                        "with an existing alert."
                    )
                }

            # ==========================================
            # CREATE NEW SECURITY ALERT
            # ==========================================

            now = datetime.now(timezone.utc)

            alert = SecurityAlert(
                source=source,
                source_reference=source_reference,

                attack_type=attack_type,

                severity=AlertSeverity(
                    policy["risk_level"]
                ),

                status=AlertStatus.NEW,

                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=protocol,
                flow_duration=flow_duration,

                confidence_score=policy["confidence"],

                is_anomaly=policy["is_anomaly"],

                occurrence_count=1,

                asset_criticality=asset_criticality,

                correlation_key=correlation_key,

                last_seen_at=now,

                description=(
                    f"{policy['reason']} "
                    f"ML classification: "
                    f"{policy['classification']}. "
                    "Experimental ML detection; "
                    "analyst review required."
                ),

                created_at=now,
                updated_at=now
            )

            # ==========================================
            # APPLY SECURITY RISK ASSESSMENT
            # ==========================================

            original_attack_type = alert.attack_type

            alert.attack_type = policy["attack_type"]

            apply_alert_risk(alert)

            alert.attack_type = original_attack_type

            alert.risk_factors = {
                **alert.risk_factors,
                "ml_classification": policy["classification"],
                "ml_predicted_class": policy["attack_type"],
                "ml_alert_policy_version": (
                    policy["alert_policy_version"]
                ),
                "ml_mode": prediction.get(
                    "mode",
                    "UNKNOWN"
                ),
                "correlation_policy_version": "1.0.0"
            }

            db.add(alert)

            db.flush()

            # ==========================================
            # RECORD INITIAL THREAT EVENT
            # ==========================================

            record_alert_event(
                db=db,
                alert=alert,
                source_reference=source_reference,
                event_type="CREATED",
                confidence=policy["confidence"],
                is_anomaly=policy["is_anomaly"]
            )

            notify_alert(db, alert)

            return {
                "alert_created": True,
                "duplicate": False,
                "correlated": False,
                "alert_id": alert.id,
                "attack_type": alert.attack_type,
                "occurrence_count": alert.occurrence_count,
                "risk_score": alert.risk_score,
                "risk_level": alert.risk_level,
                "priority": alert.priority,
                "response_due_at": (
                    alert.response_due_at.isoformat()
                    if alert.response_due_at
                    else None
                ),
                "reason": policy["reason"]
            }

    except IntegrityError:

        existing_event = find_alert_event(
            db=db,
            source=source,
            source_reference=source_reference
        )

        if existing_event is not None:

            return {
                "alert_created": False,
                "duplicate": True,
                "correlated": False,
                "alert_id": existing_event.alert_id,
                "reason": "Alert already exists for this event."
            }

        existing_alert = db.scalar(statement)

        if existing_alert is not None:

            return {
                "alert_created": False,
                "duplicate": True,
                "correlated": False,
                "alert_id": existing_alert.id,
                "reason": "Alert already exists for this event."
            }

        raise