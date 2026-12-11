# ==========================================
# NETSHIELD AI - MODULE 5 DATABASE MIGRATION
# ==========================================

from sqlalchemy import inspect
from sqlalchemy.schema import CreateColumn

from .database import engine

from .models import (
    SecurityAlert,
    SecurityIncident
)


ALERT_COLUMNS = [
    "risk_score",
    "risk_level",
    "priority",
    "risk_policy_version",
    "risk_factors",
    "is_anomaly",
    "occurrence_count",
    "asset_criticality",
    "response_due_at",
    "last_seen_at",
    "correlation_key"
]


INCIDENT_COLUMNS = [
    "risk_score",
    "risk_level",
    "priority",
    "response_due_at",
    "escalated_at",
    "escalation_reason",
    "disposition"
]


def migrate_table(connection, model, column_names):

    table = model.__table__

    inspector = inspect(connection)

    if not inspector.has_table(table.name):

        raise RuntimeError(
            f"Required table {table.name} does not exist."
        )

    existing_columns = {
        column["name"]
        for column in inspector.get_columns(table.name)
    }

    print(f"\nMigrating table: {table.name}")

    preparer = connection.dialect.identifier_preparer

    table_name = preparer.format_table(table)

    added = 0

    for column_name in column_names:

        if column_name in existing_columns:

            print(f"[SKIPPED] {column_name} already exists")

            continue

        column = table.columns[column_name]

        column_definition = str(
            CreateColumn(column).compile(
                dialect=connection.dialect
            )
        )

        statement = (
            f"ALTER TABLE {table_name} "
            f"ADD COLUMN {column_definition}"
        )

        connection.exec_driver_sql(statement)

        print(f"[ADDED] {column_name}")

        added += 1

    return added


def run_migration():

    print("=" * 65)
    print("NETSHIELD AI - MODULE 5 DATABASE MIGRATION")
    print("=" * 65)

    print(f"Database dialect: {engine.dialect.name}")

    if engine.dialect.name not in {
        "sqlite",
        "postgresql"
    }:

        raise RuntimeError(
            "Database dialect requires a separate migration."
        )

    with engine.begin() as connection:

        alert_count = migrate_table(
            connection,
            SecurityAlert,
            ALERT_COLUMNS
        )

        incident_count = migrate_table(
            connection,
            SecurityIncident,
            INCIDENT_COLUMNS
        )

    print("\n" + "=" * 65)

    print(f"Alert columns added: {alert_count}")

    print(f"Incident columns added: {incident_count}")

    print(
        f"Total columns added: "
        f"{alert_count + incident_count}"
    )

    print("MODULE 5 DATABASE MIGRATION COMPLETED")

    print("=" * 65)


if __name__ == "__main__":

    run_migration()