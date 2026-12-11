from datetime import datetime, timezone

from uuid import uuid4

from sqlalchemy import select, func

from .database import SessionLocal

from .models import (
    User,
    SecurityIncident,
    SecurityAlert,
    IncidentAlert,
    IncidentStatus,
    AlertSource,
    AlertSeverity,
    AlertStatus
)

from .incident_risk_service import (
    synchronize_incident_risk,
    synchronize_linked_incidents
)


def run_tests():

    db = SessionLocal()

    reference = f"INCIDENT-RISK-TEST-{uuid4()}"

    print("=" * 65)

    print("NETSHIELD AI - INCIDENT RISK SERVICE TEST")

    print("=" * 65)

    try:

        user = db.scalar(
            select(User)
            .where(User.is_active.is_(True))
            .order_by(User.id)
            .limit(1)
        )

        assert user is not None, "No active user available."

        now = datetime.now(timezone.utc)

        # TEST 1 - CREATE TEMPORARY INCIDENT

        incident = SecurityIncident(
            title=reference,
            description="Temporary incident risk test.",
            severity=AlertSeverity.HIGH,
            status=IncidentStatus.OPEN,
            created_by=user.id,
            created_at=now,
            updated_at=now
        )

        db.add(incident)

        db.flush()

        incident_id = incident.id

        result = synchronize_incident_risk(
            db=db,
            incident_id=incident_id
        )

        assert result["risk_score"] is None

        assert result["assessment_status"] == "UNASSESSED"

        print("\nTEST 1 - INCIDENT WITHOUT ALERTS")
        print("Assessment:", result["assessment_status"])
        print("PASSED")

        # TEST 2 - CREATE AND LINK HIGH-RISK ALERT

        alert = SecurityAlert(
            source=AlertSource.HISTORICAL,
            source_reference=reference,
            attack_type="SSH-Bruteforce",
            severity=AlertSeverity.HIGH,
            status=AlertStatus.NEW,
            description="Temporary linked alert.",
            risk_score=70,
            risk_level="HIGH",
            priority="P2",
            occurrence_count=1,
            asset_criticality="UNKNOWN",
            created_at=now,
            updated_at=now
        )

        db.add(alert)

        db.flush()

        link = IncidentAlert(
            incident_id=incident.id,
            alert_id=alert.id,
            linked_by=user.id,
            linked_at=now
        )

        db.add(link)

        db.flush()

        result = synchronize_incident_risk(
            db=db,
            incident_id=incident_id
        )

        assert result["risk_score"] == 70

        assert result["risk_level"] == "HIGH"

        assert result["priority"] == "P2"

        assert incident.response_due_at is not None

        original_deadline = incident.response_due_at

        print("\nTEST 2 - LINKED ALERT RISK INHERITANCE")
        print("Risk Score:", result["risk_score"])
        print("Risk Level:", result["risk_level"])
        print("Priority:", result["priority"])
        print("PASSED")

        # TEST 3 - ESCALATE LINKED ALERT

        alert.risk_score = 76

        alert.risk_level = "CRITICAL"

        alert.priority = "P1"

        alert.severity = AlertSeverity.CRITICAL

        db.flush()

        result = synchronize_linked_incidents(
            db=db,
            alert_id=alert.id
        )

        assert result["linked_incidents"] == 1

        assert result["updated_incidents"] == 1

        assert result["escalated_incidents"] == 1

        assert incident.risk_score == 76

        assert incident.risk_level == "CRITICAL"

        assert incident.priority == "P1"

        print("\nTEST 3 - AUTOMATIC INCIDENT ESCALATION")
        print("Risk Score:", incident.risk_score)
        print("Risk Level:", incident.risk_level)
        print("Priority:", incident.priority)
        print("PASSED")

        # TEST 4 - RESPONSE DEADLINE

        assert incident.response_due_at < original_deadline

        print("\nTEST 4 - RESPONSE DEADLINE ESCALATION")
        print("PASSED")

        # TEST 5 - ESCALATION DETAILS

        assert incident.escalated_at is not None

        assert incident.escalation_reason is not None

        print("\nTEST 5 - ESCALATION DETAILS")
        print(incident.escalation_reason)
        print("PASSED")

        # TEST 6 - DATABASE UPDATE VERIFICATION

        db.flush()

        db.expire_all()

        saved_incident = db.get(
            SecurityIncident,
            incident_id
        )

        assert saved_incident.risk_score == 76

        assert saved_incident.priority == "P1"

        print("\nTEST 6 - DATABASE UPDATE VERIFIED")
        print("PASSED")

        # TEST 7 - CLOSED INCIDENT PROTECTION

        saved_incident.status = IncidentStatus.CLOSED

        alert.risk_score = 90

        db.flush()

        result = synchronize_incident_risk(
            db=db,
            incident_id=incident_id
        )

        assert result["updated"] is False

        assert saved_incident.risk_score == 76

        print("\nTEST 7 - CLOSED INCIDENT PROTECTION")
        print("PASSED")

        # TEST 8 - TEMPORARY DATA CLEANUP

        db.rollback()

        remaining_incidents = db.scalar(
            select(func.count(SecurityIncident.id))
            .where(SecurityIncident.title == reference)
        )

        remaining_alerts = db.scalar(
            select(func.count(SecurityAlert.id))
            .where(
                SecurityAlert.source_reference == reference
            )
        )

        assert remaining_incidents == 0

        assert remaining_alerts == 0

        print("\nTEST 8 - TEMPORARY DATA CLEANUP")
        print("PASSED")

        print("\n" + "=" * 65)

        print("ALL INCIDENT RISK SERVICE TESTS PASSED")

        print("Temporary incidents remaining:", remaining_incidents)

        print("Temporary alerts remaining:", remaining_alerts)

        print("=" * 65)

    except Exception:

        db.rollback()

        raise

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()