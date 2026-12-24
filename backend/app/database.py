# NetShield AI — Database connection
# Developed by Krish | SKK Projects
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.config import settings
from sqlalchemy import inspect, text
connect_args = {"check_same_thread": False, "timeout": 30} if settings.DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(settings.DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


def utcnow() -> datetime:
    """Current UTC time without timezone info (stored the same way in every database)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

MIGRATIONS = {
    "users": {
        "requested_role": "VARCHAR(20)",
        "approval_status": "VARCHAR(20) NOT NULL DEFAULT 'approved'",
    },
    "traffic_flows": {"true_label": "VARCHAR(30)"},
}


def migrate_missing_columns() -> None:
    """Add columns introduced after a database was created, without deleting any data."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as connection:
        for table, columns in MIGRATIONS.items():
            if table not in tables:
                continue
            existing = {column["name"] for column in inspector.get_columns(table)}
            for name, definition in columns.items():
                if name not in existing:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}"))


def get_db():
    """FastAPI dependency: opens a DB session for one request and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
