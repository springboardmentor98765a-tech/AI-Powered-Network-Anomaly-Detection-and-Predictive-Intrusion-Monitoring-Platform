
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


class Settings(BaseSettings):
    DATABASE_URL: str
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    GOOGLE_CLIENT_ID: str = ""

    # Network monitoring
    TSHARK_PATH: str = ""
    MONITOR_ALLOWED_INTERFACES: str = ""
    MONITOR_RETENTION_HOURS: int = 24

    # Email notifications - Module 5
    EMAIL_ADDRESS: str = ""
    EMAIL_APP_PASSWORD: str = ""
    SMTP_SERVER: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    ALERT_RECIPIENTS: str = ""

    model_config = SettingsConfigDict(
        env_file=BACKEND_ENV_FILE,
        extra="ignore"
    )


settings = Settings()
