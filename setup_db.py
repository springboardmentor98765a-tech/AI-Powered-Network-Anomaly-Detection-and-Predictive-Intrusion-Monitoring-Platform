import getpass, urllib.parse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import models

pw = getpass.getpass("Enter PostgreSQL postgres password: ")
url = "postgresql+psycopg2://postgres:" + urllib.parse.quote_plus(pw) + "@localhost:5432/rahul_auth_db"
eng = create_engine(url)
models.Base.metadata.create_all(bind=eng)
Session = sessionmaker(bind=eng)
db = Session()
roles = [
    ("Administrator", "Manage users, roles, teams, platform settings, and audit logs."),
    ("Security Analyst", "View network activity, review alerts, and investigate suspicious events."),
    ("Team Lead / Supervisor", "View team-level dashboards and oversee assigned analysts and incidents."),
]
for n, d in roles:
    if not db.query(models.Role).filter(models.Role.role_name == n).first():
        db.add(models.Role(role_name=n, description=d))
db.commit()
db.close()
print("Tables and roles ready")
