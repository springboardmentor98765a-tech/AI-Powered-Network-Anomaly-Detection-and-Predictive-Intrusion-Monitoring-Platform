# ==========================================
# NETSHIELD AI - EXISTING ALERT RISK BACKFILL
# ==========================================

import argparse

from sqlalchemy import select

from .database import SessionLocal

from .models import SecurityAlert

from .risk_service import apply_alert_risk


# ==========================================
# BACKFILL EXISTING ALERT RISK INFORMATION
# ==========================================

def backfill_alert_risk(dry_run=True):

    db = SessionLocal()

    updated_count = 0

    print("=" * 65)
    print("NETSHIELD AI - ALERT RISK BACKFILL")
    print("=" * 65)

    print(
        "Execution Mode:",
        "PREVIEW" if dry_run else "DATABASE UPDATE"
    )

    try:

        statement = (
            select(SecurityAlert)
            .where(SecurityAlert.risk_score.is_(None))
            .order_by(SecurityAlert.id)
        )

        if not dry_run:
            statement = statement.with_for_update()

        alerts = db.scalars(statement).all()

        print(
            f"\nUnassessed alerts found: {len(alerts)}"
        )

        for alert in alerts:

            print("\n" + "-" * 65)

            print("Alert ID:", alert.id)

            print("Threat Type:", alert.attack_type)

            print("Existing Status:", alert.status.value)

            # Preserve existing operational deadline.
            # Do not introduce retroactive deadlines
            # for alerts created before Module 5.

            original_deadline = alert.response_due_at

            result = apply_alert_risk(alert)

            alert.response_due_at = original_deadline

            print("Risk Score:", result["risk_score"])

            print("Risk Level:", result["risk_level"])

            print("Priority:", result["priority"])

            print(
                "Policy Version:",
                result["policy_version"]
            )

            updated_count += 1

        if dry_run:

            db.rollback()

            print("\n" + "=" * 65)

            print("PREVIEW COMPLETED")

            print("No database records were modified.")

        else:

            db.commit()

            print("\n" + "=" * 65)

            print("DATABASE UPDATE COMPLETED")

            print("Risk information saved successfully.")

        print("Alerts processed:", updated_count)

        print("=" * 65)

    except Exception as error:

        db.rollback()

        print("\nBACKFILL FAILED")

        print("Database changes rolled back.")

        print("Error:", str(error))

        raise

    finally:

        db.close()


# ==========================================
# COMMAND LINE EXECUTION
# ==========================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Backfill NetShield AI alert risk information."
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Save calculated risk information to the database."
    )

    args = parser.parse_args()

    backfill_alert_risk(
        dry_run=not args.apply
    )