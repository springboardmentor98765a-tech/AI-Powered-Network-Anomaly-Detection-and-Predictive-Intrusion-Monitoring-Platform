from uuid import uuid4

from sqlalchemy import select, func

from .database import SessionLocal

from .models import (
    SecurityAlert,
    SecurityAlertEvent,
    AlertSource
)

from .ml_alert_service import create_ml_alert


def run_tests():

    db = SessionLocal()

    reference = f"CORRELATION-TEST-{uuid4()}"

    print("=" * 65)
    print("NETSHIELD AI - CORRELATION INTEGRATION TEST")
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

    # Unique test network identity

    test_number = uuid4().int % 65534 + 1

    source_ip = f"2001:db8::{test_number:x}"

    event_data = {
        "prediction": prediction,
        "source": AlertSource.HISTORICAL,
        "source_ip": source_ip,
        "destination_ip": "192.0.2.20",
        "destination_port": 22,
        "protocol": "6"
    }

    try:

        # TEST 1 - CREATE INITIAL ALERT

        first = create_ml_alert(
            db=db,
            source_reference=f"{reference}-001",
            **event_data
        )

        assert first["alert_created"] is True
        assert first["risk_score"] == 70
        assert first["priority"] == "P2"

        alert_id = first["alert_id"]

        print("\nTEST 1 - INITIAL ALERT CREATED")
        print("Alert ID:", alert_id)
        print("Risk Score:", first["risk_score"])
        print("Priority:", first["priority"])
        print("PASSED")

        # TEST 2 - CORRELATE REPEATED EVENTS

        print("\nTEST 2 - AUTOMATIC THREAT CORRELATION")

        for number, expected_score in [
            (2, 72),
            (3, 74),
            (4, 76)
        ]:

            result = create_ml_alert(
                db=db,
                source_reference=(
                    f"{reference}-{number:03d}"
                ),
                **event_data
            )

            assert result["alert_created"] is False

            assert result["correlated"] is True

            assert result["duplicate"] is False

            assert result["alert_id"] == alert_id

            assert result["risk_score"] == expected_score

            assert result["occurrence_count"] == number

            print(
                f"Occurrences: {result['occurrence_count']} | "
                f"Risk: {result['risk_score']} | "
                f"Priority: {result['priority']}"
            )

        print("PASSED")

        # TEST 3 - AUTOMATIC CRITICAL ESCALATION

        alert = db.get(SecurityAlert, alert_id)

        assert alert.risk_score == 76

        assert alert.risk_level == "CRITICAL"

        assert alert.priority == "P1"

        assert alert.occurrence_count == 4

        print("\nTEST 3 - AUTOMATIC CRITICAL ESCALATION")
        print("Risk Level:", alert.risk_level)
        print("Priority:", alert.priority)
        print("PASSED")

        # TEST 4 - DUPLICATE CORRELATED EVENT

        duplicate = create_ml_alert(
            db=db,
            source_reference=f"{reference}-004",
            **event_data
        )

        assert duplicate["duplicate"] is True

        assert duplicate["alert_id"] == alert_id

        assert alert.occurrence_count == 4

        assert alert.risk_score == 76

        print("\nTEST 4 - DUPLICATE EVENT PREVENTION")
        print("Occurrence count unchanged:", alert.occurrence_count)
        print("PASSED")

        # TEST 5 - VERIFY INDIVIDUAL EVENT HISTORY

        events = db.scalars(
            select(SecurityAlertEvent)
            .where(
                SecurityAlertEvent.alert_id == alert_id
            )
            .order_by(SecurityAlertEvent.id)
        ).all()

        assert len(events) == 4

        assert [event.event_type for event in events] == [
            "CREATED",
            "CORRELATED",
            "CORRELATED",
            "ESCALATED"
        ]

        print("\nTEST 5 - INDIVIDUAL EVENT HISTORY")

        for event in events:

            print(
                f"{event.event_type} | "
                f"Risk: {event.risk_score} | "
                f"Priority: {event.priority}"
            )

        print("PASSED")

        # TEST 6 - DIFFERENT DESTINATION

        different_event = {
            **event_data,
            "destination_ip": "192.0.2.30"
        }

        separate = create_ml_alert(
            db=db,
            source_reference=f"{reference}-005",
            **different_event
        )

        assert separate["alert_created"] is True

        assert separate["alert_id"] != alert_id

        print("\nTEST 6 - DIFFERENT THREAT SEPARATION")
        print("PASSED")

        # TEST 7 - VERIFY DATABASE RECORD COUNTS

        alert_count_statement = select(
            func.count(SecurityAlert.id)
        ).where(
            SecurityAlert.source_reference.startswith(
                reference
            )
        )

        event_count_statement = select(
            func.count(SecurityAlertEvent.id)
        ).where(
            SecurityAlertEvent.source_reference.startswith(
                reference
            )
        )

        alert_count = db.scalar(alert_count_statement)

        event_count = db.scalar(event_count_statement)

        assert alert_count == 2

        assert event_count == 5

        print("\nTEST 7 - DATABASE RECORD VERIFICATION")

        print("Security alerts:", alert_count)

        print("Individual threat events:", event_count)

        print("PASSED")

        # TEST 8 - TEMPORARY DATA CLEANUP

        db.rollback()

        assert db.scalar(alert_count_statement) == 0

        assert db.scalar(event_count_statement) == 0

        print("\nTEST 8 - TEMPORARY DATA CLEANUP")
        print("PASSED")

        print("\n" + "=" * 65)

        print("ALL CORRELATION INTEGRATION TESTS PASSED")

        print("Temporary alerts remaining: 0")

        print("Temporary events remaining: 0")

        print("=" * 65)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()