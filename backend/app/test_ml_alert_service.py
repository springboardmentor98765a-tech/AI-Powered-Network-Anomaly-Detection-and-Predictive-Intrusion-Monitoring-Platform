import json

from uuid import uuid4

from sqlalchemy import select

from .database import SessionLocal

from .models import SecurityAlert, AlertSource

from .ml_alert_service import create_ml_alert


def build_prediction(
    attack_type,
    confidence,
    is_anomaly,
    classification,
    requires_review
):

    return {
        "mode": "EXPERIMENTAL",

        "random_forest": {
            "predicted_class": attack_type,
            "confidence": confidence
        },

        "isolation_forest": {
            "is_anomaly": is_anomaly
        },

        "assessment": {
            "classification": classification,
            "requires_review": requires_review
        }
    }


def run_tests():

    db = SessionLocal()

    test_reference = f"ML-TEST-{uuid4()}"

    print("=" * 65)
    print("NETSHIELD AI - ML ALERT SERVICE TEST")
    print("=" * 65)

    try:

        # TEST 1 - NORMAL TRAFFIC

        normal_prediction = build_prediction(
            "Benign",
            0.99,
            False,
            "NORMAL",
            False
        )

        normal_result = create_ml_alert(
            db=db,
            prediction=normal_prediction,
            source_reference=f"{test_reference}-NORMAL",
            source=AlertSource.HISTORICAL
        )

        assert normal_result["alert_created"] is False

        print("\nTEST 1 - NORMAL TRAFFIC")
        print(json.dumps(normal_result, indent=4))
        print("PASSED")

        # TEST 2 - KNOWN ATTACK

        attack_prediction = build_prediction(
            "SSH-Bruteforce",
            1.0,
            True,
            "KNOWN_ATTACK",
            True
        )

        attack_result = create_ml_alert(
            db=db,
            prediction=attack_prediction,
            source_reference=f"{test_reference}-ATTACK",
            source=AlertSource.HISTORICAL
        )

        assert attack_result["alert_created"] is True

        assert attack_result["risk_score"] == 70

        assert attack_result["priority"] == "P2"

        print("\nTEST 2 - KNOWN ATTACK")
        print(json.dumps(attack_result, indent=4))
        print("PASSED")

        # TEST 3 - DATABASE RECORD VERIFICATION

        alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.id == attack_result["alert_id"]
            )
        )

        assert alert is not None

        assert alert.risk_score == 70

        assert alert.risk_level == "HIGH"

        assert alert.priority == "P2"

        assert alert.response_due_at is not None

        print("\nTEST 3 - DATABASE RECORD VERIFICATION")
        print("PASSED")

        # TEST 4 - DUPLICATE PREVENTION

        duplicate_result = create_ml_alert(
            db=db,
            prediction=attack_prediction,
            source_reference=f"{test_reference}-ATTACK",
            source=AlertSource.HISTORICAL
        )

        assert duplicate_result["alert_created"] is False

        assert duplicate_result["duplicate"] is True

        assert (
            duplicate_result["alert_id"]
            == attack_result["alert_id"]
        )

        print("\nTEST 4 - DUPLICATE PREVENTION")
        print(json.dumps(duplicate_result, indent=4))
        print("PASSED")

        # TEST 5 - SUSPICIOUS NETWORK TRAFFIC

        suspicious_prediction = build_prediction(
            "Benign",
            0.99,
            True,
            "SUSPICIOUS",
            True
        )

        suspicious_result = create_ml_alert(
            db=db,
            prediction=suspicious_prediction,
            source_reference=f"{test_reference}-SUSPICIOUS",
            source=AlertSource.HISTORICAL
        )

        assert suspicious_result["alert_created"] is True

        assert suspicious_result["risk_score"] == 25

        assert suspicious_result["priority"] == "P3"

        print("\nTEST 5 - SUSPICIOUS TRAFFIC")
        print(json.dumps(suspicious_result, indent=4))
        print("PASSED")

        # Remove temporary test records

        db.rollback()

        remaining_alerts = db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.source_reference.startswith(
                    test_reference
                )
            )
        ).all()

        assert len(remaining_alerts) == 0

        print("\nTEST 6 - TEST DATA CLEANUP")
        print("PASSED")

        print("\n" + "=" * 65)

        print("ALL ML ALERT SERVICE TESTS PASSED")

        print("Temporary test records rolled back.")

        print("=" * 65)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()