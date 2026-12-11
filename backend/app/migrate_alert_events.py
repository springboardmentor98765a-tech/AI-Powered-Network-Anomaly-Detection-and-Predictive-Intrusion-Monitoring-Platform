from sqlalchemy import inspect

from .database import engine

from .models import SecurityAlertEvent


def migrate():

    print("=" * 65)
    print("NETSHIELD AI - ALERT EVENT MIGRATION")
    print("=" * 65)

    inspector = inspect(engine)

    table_name = SecurityAlertEvent.__tablename__

    if inspector.has_table(table_name):

        print("Table already exists:", table_name)

        print("No migration required.")

    else:

        SecurityAlertEvent.__table__.create(
            bind=engine,
            checkfirst=True
        )

        print("Table created:", table_name)

    inspector = inspect(engine)

    assert inspector.has_table(table_name)

    print("\nVerified columns:")

    for column in inspector.get_columns(table_name):

        print("-", column["name"])

    print("\nMIGRATION COMPLETED SUCCESSFULLY")

    print("=" * 65)


if __name__ == "__main__":

    migrate()