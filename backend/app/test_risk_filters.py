# ==========================================
# NETSHIELD AI - RISK FILTER TEST
# ==========================================

from sqlalchemy import select

from .database import SessionLocal

from .models import SecurityAlert

from .risk_filters import (
    RiskLevel,
    SecurityPriority,
    RiskAssessmentStatus,
    build_risk_filters
)


# ==========================================
# EXECUTE READ-ONLY DATABASE QUERY
# ==========================================

def execute_filter(db, **filters):

    conditions = build_risk_filters(**filters)

    statement = (
        select(SecurityAlert)
        .where(*conditions)
        .order_by(SecurityAlert.id)
    )

    return db.scalars(statement).all()


# ==========================================
# DISPLAY FILTER RESULTS
# ==========================================

def display_results(title, alerts):

    print("\n" + "-" * 65)

    print(title)

    print("Matching alerts:", len(alerts))

    for alert in alerts:

        print(
            f"ID: {alert.id} | "
            f"Threat: {alert.attack_type} | "
            f"Risk: {alert.risk_score} | "
            f"Level: {alert.risk_level} | "
            f"Priority: {alert.priority}"
        )


# ==========================================
# RUN FILTER TESTS
# ==========================================

def run_tests():

    db = SessionLocal()

    print("=" * 65)
    print("NETSHIELD AI - SECURITY RISK FILTER TEST")
    print("=" * 65)

    try:

        # TEST 1 - HIGH RISK ALERTS

        alerts = execute_filter(
            db,
            risk_level=RiskLevel.HIGH
        )

        assert all(
            alert.risk_level == "HIGH"
            for alert in alerts
        )

        display_results(
            "TEST 1 - HIGH RISK ALERTS",
            alerts
        )

        # TEST 2 - P2 PRIORITY ALERTS

        alerts = execute_filter(
            db,
            priority=SecurityPriority.P2
        )

        assert all(
            alert.priority == "P2"
            for alert in alerts
        )

        display_results(
            "TEST 2 - P2 PRIORITY ALERTS",
            alerts
        )

        # TEST 3 - CRITICAL ALERTS

        alerts = execute_filter(
            db,
            risk_level=RiskLevel.CRITICAL
        )

        assert all(
            alert.risk_level == "CRITICAL"
            for alert in alerts
        )

        display_results(
            "TEST 3 - CRITICAL ALERTS",
            alerts
        )

        # TEST 4 - RISK SCORE RANGE

        alerts = execute_filter(
            db,
            min_risk_score=50,
            max_risk_score=74
        )

        assert all(
            50 <= alert.risk_score <= 74
            for alert in alerts
        )

        display_results(
            "TEST 4 - RISK SCORE BETWEEN 50 AND 74",
            alerts
        )

        # TEST 5 - UNASSESSED ALERTS

        alerts = execute_filter(
            db,
            assessment_status=(
                RiskAssessmentStatus.UNASSESSED
            )
        )

        assert all(
            alert.risk_score is None
            for alert in alerts
        )

        display_results(
            "TEST 5 - UNASSESSED ALERTS",
            alerts
        )

        # TEST 6 - COMBINED FILTERS

        alerts = execute_filter(
            db,
            risk_level=RiskLevel.HIGH,
            priority=SecurityPriority.P2,
            min_risk_score=50,
            max_risk_score=74
        )

        assert all(
            alert.risk_level == "HIGH"
            and alert.priority == "P2"
            and 50 <= alert.risk_score <= 74
            for alert in alerts
        )

        display_results(
            "TEST 6 - COMBINED SECURITY FILTERS",
            alerts
        )

        # TEST 7 - INVALID RISK SCORE RANGE

        try:

            build_risk_filters(
                min_risk_score=90,
                max_risk_score=20
            )

        except ValueError:

            print(
                "\nTEST 7 - INVALID RANGE REJECTED"
            )

        else:

            raise AssertionError(
                "Invalid risk score range was accepted."
            )

        print("\n" + "=" * 65)

        print("ALL RISK FILTER TESTS PASSED")

        print("=" * 65)

    finally:

        db.close()


if __name__ == "__main__":

    run_tests()