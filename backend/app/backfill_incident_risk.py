import argparse

from sqlalchemy import select

from .database import SessionLocal

from .models import (
    SecurityIncident,
    IncidentStatus
)

from .incident_risk_service import (
    synchronize_incident_risk
)


def backfill_incident_risk(apply=False):

    db = SessionLocal()

    print("=" * 65)
    print("NETSHIELD AI - INCIDENT RISK BACKFILL")
    print("=" * 65)

    print(
        "Execution Mode:",
        "APPLY CHANGES" if apply else "DRY RUN"
    )

    processed = 0
    updated = 0
    unassessed = 0

    try:

        # ==========================================
        # SELECT ACTIVE UNASSESSED INCIDENTS
        # ==========================================

        statement = (
            select(SecurityIncident.id)
            .where(
                SecurityIncident.risk_score.is_(None),
                SecurityIncident.status.in_([
                    IncidentStatus.OPEN,
                    IncidentStatus.INVESTIGATING,
                    IncidentStatus.CONTAINED
                ])
            )
            .order_by(SecurityIncident.id)
        )

        incident_ids = db.scalars(statement).all()

        print(
            "Eligible incidents:",
            len(incident_ids)
        )

        # ==========================================
        # PROCESS INCIDENTS
        # ==========================================

        for incident_id in incident_ids:

            incident = db.scalar(
                select(SecurityIncident)
                .where(
                    SecurityIncident.id == incident_id
                )
                .with_for_update()
            )

            if incident is None:
                continue

            if incident.risk_score is not None:
                continue

            if incident.status in (
                IncidentStatus.RESOLVED,
                IncidentStatus.CLOSED
            ):
                continue

            original_deadline = incident.response_due_at

            result = synchronize_incident_risk(
                db=db,
                incident_id=incident_id
            )

            processed += 1

            # Preserve existing response deadlines.
            # Do not introduce retrospective deadlines.

            incident.response_due_at = original_deadline

            if result["risk_score"] is None:

                unassessed += 1

                print(
                    f"Incident {incident_id}: "
                    "UNASSESSED - insufficient evidence"
                )

                continue

            updated += 1

            print(
                f"Incident {incident_id}: "
                f"Score={result['risk_score']} | "
                f"Risk={result['risk_level']} | "
                f"Priority={result['priority']}"
            )

        # ==========================================
        # TRANSACTION MANAGEMENT
        # ==========================================

        if apply:

            db.commit()

            print("\nDatabase changes committed.")

        else:

            db.rollback()

            print("\nDry run completed.")
            print("No database changes saved.")

        # ==========================================
        # EXECUTION SUMMARY
        # ==========================================

        print("\n" + "=" * 65)

        print("BACKFILL SUMMARY")

        print("Processed incidents:", processed)

        print(
            "Updated incidents:"
            if apply else "Proposed updates:",
            updated
        )

        print(
            "Remaining unassessed incidents:",
            unassessed
        )

        print("=" * 65)

    except Exception:

        db.rollback()

        print("\nBACKFILL FAILED")
        print("All transaction changes rolled back.")

        raise

    finally:

        db.close()


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="NetShield AI Incident Risk Backfill"
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Commit incident risk changes to the database."
    )

    args = parser.parse_args()

    backfill_incident_risk(
        apply=args.apply
    )