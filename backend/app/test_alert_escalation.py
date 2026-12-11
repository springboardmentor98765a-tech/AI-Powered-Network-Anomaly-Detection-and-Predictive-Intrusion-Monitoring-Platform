from datetime import datetime, timezone, timedelta
from uuid import uuid4

from sqlalchemy import select, func

from .database import SessionLocal

from .models import (
    SecurityAlert,
    AlertSource,
    AlertStatus
)

from .ml_alert_service import create_ml_alert

from .alert_correlation import (
    generate_correlation_key,
    find_correlated_alert
)

from .alert_escalation import escalate_correlated_alert


def run_tests():

    db = SessionLocal()

    reference = f"ESCALATION-TEST-{uuid4()}"

    print("=" * 65)
    print("NETSHIELD AI - ALERT ESCALATION TEST")
    print("=" * 65)

    prediction = {
        "mode": "EXPERIMENTAL",

        "random_forest": {
            "predicted_class": "SSH-Bruteforce",
            "confidence": 1.0
        },

        "isolation_forest": {
            "is_anomaly": True
        },

        "assessment": {
            "classification": "KNOWN_ATTACK",
            "requires_review": True
        }
    }

    try:

        # TEST 1 - CREATE INITIAL ALERT

        result = create_ml_alert(
            db=db,
            prediction=prediction,
            source_reference=reference,
            source=AlertSource.HISTORICAL,
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            destination_port=22,
            protocol="6"
        )

        assert result["alert_created"] is True

        alert = db.get(
            SecurityAlert,
            result["alert_id"]
        )

        assert alert.risk_score == 70
        assert alert.priority == "P2"

        original_deadline = alert.response_due_at

        alert.correlation_key = generate_correlation_key(
            source=alert.source,
            attack_type=alert.attack_type,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            destination_port=alert.destination_port,
            protocol=alert.protocol
        )

        alert.last_seen_at = datetime.now(timezone.utc)

        db.flush()

        print("\nTEST 1 - INITIAL ALERT CREATED")

        print("Risk Score:", alert.risk_score)
        print("Priority:", alert.priority)
        print("PASSED")

        # TEST 2 - FIND CORRELATED ALERT

        correlated = find_correlated_alert(
            db,
            alert.correlation_key
        )

        assert correlated is not None
        assert correlated.id == alert.id

        print("\nTEST 2 - CORRELATED ALERT FOUND")
        print("PASSED")

        # TEST 3 - REPEATED THREAT ESCALATION

        print("\nTEST 3 - REPEATED THREAT ESCALATION")

        for expected_score in [72, 74, 76]:

            result = escalate_correlated_alert(
                alert=correlated,
                confidence=1.0,
                is_anomaly=True
            )

            assert result["risk_score"] == expected_score

            print(
                f"Occurrences: {result['occurrence_count']} | "
                f"Risk: {result['risk_score']} | "
                f"Level: {result['risk_level']} | "
                f"Priority: {result['priority']}"
            )

        assert alert.occurrence_count == 4

        assert alert.risk_score == 76

        assert alert.risk_level == "CRITICAL"

        assert alert.priority == "P1"

        assert result["priority_escalated"] is True

        print("PASSED")

        # TEST 4 - RESPONSE DEADLINE ESCALATION

        assert alert.response_due_at < original_deadline

        print("\nTEST 4 - RESPONSE DEADLINE SHORTENED")
        print("PASSED")

        # TEST 5 - VERIFY DATABASE UPDATE

        db.flush()

        alert_id = alert.id

        db.expire_all()

        saved_alert = db.get(SecurityAlert, alert_id)

        assert saved_alert.risk_score == 76

        assert saved_alert.priority == "P1"

        assert saved_alert.occurrence_count == 4

        print("\nTEST 5 - DATABASE UPDATE VERIFIED")
        print("PASSED")

        # TEST 6 - EXPIRED CORRELATION WINDOW

        saved_alert.last_seen_at = (
            datetime.now(timezone.utc)
            - timedelta(minutes=16)
        )

        db.flush()

        assert find_correlated_alert(
            db,
            saved_alert.correlation_key
        ) is None

        print("\nTEST 6 - EXPIRED CORRELATION WINDOW")
        print("PASSED")

        # TEST 7 - RESOLVED ALERT EXCLUSION

        saved_alert.last_seen_at = datetime.now(
            timezone.utc
        )

        saved_alert.status = AlertStatus.RESOLVED

        db.flush()

        assert find_correlated_alert(
            db,
            saved_alert.correlation_key
        ) is None

        print("\nTEST 7 - RESOLVED ALERT EXCLUDED")
        print("PASSED")

        # TEST 8 - REMOVE TEMPORARY TEST DATA

        db.rollback()

        remaining = db.scalar(
            select(func.count(SecurityAlert.id))
            .where(
                SecurityAlert.source_reference == reference
            )
        )

        assert remaining == 0

        print("\nTEST 8 - TEMPORARY DATA CLEANUP")
        print("PASSED")

        print("\n" + "=" * 65)

        print("ALL ALERT ESCALATION TESTS PASSED")

        print("Temporary records remaining:", remaining)

        print("=" * 65)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()