from getpass import getpass

from sqlalchemy import select

from .database import SessionLocal
from .models import User, Role, ApprovalStatus
from .security import hash_password


DEVELOPER_ACCOUNTS = [
    {
        "full_name": "Dev Analyst",
        "email": "analyst@netshield.test",
        "role": Role.SECURITY_ANALYST
    },
    {
        "full_name": "Dev SOC",
        "email": "soc@netshield.test",
        "role": Role.SOC_TEAM
    },
    {
        "full_name": "Dev Enterprise",
        "email": "enterprise@netshield.test",
        "role": Role.ENTERPRISE
    },
    {
        "full_name": "Dev Administrator",
        "email": "admin@netshield.test",
        "role": Role.ADMINISTRATOR
    }
]


def seed_developer_accounts():

    print("\n======================================")
    print("NETSHIELD AI - DEVELOPER ACCOUNT SETUP")
    print("======================================\n")

    db = SessionLocal()

    created = 0
    skipped = 0

    try:

        for account in DEVELOPER_ACCOUNTS:

            existing_user = db.scalar(
                select(User).where(
                    User.email == account["email"]
                )
            )

            if existing_user:

                print(f"Already exists: {account['email']}")
                skipped += 1
                continue

            print(f"\nCreating: {account['full_name']}")
            print(f"Email: {account['email']}")
            print(f"Role: {account['role'].value}")

            while True:

                password = getpass("Enter password: ")
                confirm_password = getpass("Confirm password: ")

                if len(password) < 12:

                    print("Password must contain at least 12 characters.")
                    continue

                if password != confirm_password:

                    print("Passwords do not match. Try again.")
                    continue

                break

            user = User(
                full_name=account["full_name"],
                email=account["email"],
                password_hash=hash_password(password),
                role=account["role"],
                organization_name="NetShield Development",
                is_active=True,
                is_verified=False,
                approval_status=ApprovalStatus.APPROVED
            )

            db.add(user)

            created += 1

            print("Account prepared successfully.")

        db.commit()

        print("\n======================================")
        print("DEVELOPER ACCOUNT SETUP COMPLETED")
        print("======================================")
        print(f"Accounts created: {created}")
        print(f"Accounts skipped: {skipped}")
        print("======================================\n")

    except Exception as error:

        db.rollback()

        print("\nAccount creation failed.")
        print("Database changes rolled back.")
        print(f"Error: {type(error).__name__}")

        raise SystemExit(1)

    finally:

        db.close()


if __name__ == "__main__":

    confirmation = input(
        "Confirm this is your DEVELOPMENT database (yes/no): "
    )

    if confirmation.strip().lower() == "yes":

        seed_developer_accounts()

    else:

        print("Account creation cancelled.")