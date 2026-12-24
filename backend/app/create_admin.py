# NetShield AI — Create (or reset) an administrator account from the command line
"""
NetShield AI never creates accounts by itself, so the first administrator
is created with this command. The password is typed in (hidden),
never passed on the command line.

Local:
    python -m app.create_admin --username admin --email admin@example.com
Docker Compose:
    docker compose exec backend python -m app.create_admin --username admin --email admin@example.com
"""
import argparse
import getpass
import sys

from app import models
from app.auth import hash_password
from app.database import Base, SessionLocal, engine, migrate_missing_columns


def has_admin() -> bool:
    db = SessionLocal()
    try:
        return db.query(models.User.id).filter(models.User.role == "admin", models.User.is_active).first() is not None
    finally:
        db.close()


def create_admin(username: str, email: str, password: str, full_name: str = "") -> str:
    """Create the admin, or promote/reset an existing user with that username. Returns 'created' or 'updated'."""
    Base.metadata.create_all(bind=engine)
    migrate_missing_columns()
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.username == username).first()
        action = "updated" if user else "created"
        if user is None:
            if db.query(models.User).filter(models.User.email == email.lower()).first():
                raise ValueError("Another account already uses that email address.")
            user = models.User(username=username, email=email.lower())
            db.add(user)
        user.full_name = full_name or user.full_name or "Administrator"
        user.hashed_password = hash_password(password)
        user.role = "admin"
        user.approval_status = "approved"
        user.is_active = True
        db.add(models.AuditLog(username="system", action="admin_bootstrap", details=f"{action} {username}"))
        db.commit()
        return action
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or reset a NetShield AI administrator")
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--full-name", default="")
    args = parser.parse_args()

    password = getpass.getpass("New admin password (min 8 characters): ")
    if len(password) < 8 or len(password.encode()) > 72:
        print("Password must be 8-72 bytes long.", file=sys.stderr)
        return 1
    if getpass.getpass("Repeat password: ") != password:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    try:
        action = create_admin(args.username, args.email, password, args.full_name)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"Administrator '{args.username}' {action}. You can now sign in.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
