
from sqlalchemy import inspect, text

from app.database import engine


def migrate_agent_device_column():
    """Safely add agent_device_id to existing capture_sessions tables."""

    with engine.begin() as connection:
        inspector = inspect(connection)

        tables = inspector.get_table_names()

        if "capture_sessions" not in tables:
            raise RuntimeError("capture_sessions table does not exist")

        if "agent_devices" not in tables:
            raise RuntimeError("agent_devices table does not exist")

        columns = {
            column["name"]
            for column in inspector.get_columns("capture_sessions")
        }

        if "agent_device_id" not in columns:
            connection.execute(text("""
                ALTER TABLE capture_sessions
                ADD COLUMN agent_device_id INTEGER
                REFERENCES agent_devices(id)
                ON DELETE SET NULL
            """))

        connection.execute(text("""
            CREATE INDEX IF NOT EXISTS
            ix_capture_sessions_agent_device_id
            ON capture_sessions (agent_device_id)
        """))

    return "Agent device migration completed successfully"
