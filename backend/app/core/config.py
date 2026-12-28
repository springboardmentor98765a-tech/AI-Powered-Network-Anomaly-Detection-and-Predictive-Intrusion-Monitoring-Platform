import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "NetShield AI"
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "netshield-super-secret-key-change-in-production-2026")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 8  # 8 hours

    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg://postgres:admin@localhost:5432/netshield"
    )

    # Optional SMTP Configuration for Email Notifications
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "alerts@netshield.ai"
    SMTP_USE_TLS: bool = True
    
    CORS_ORIGINS: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    def get_cors_origins(self) -> list[str]:
        origins = list(self.CORS_ORIGINS)
        vercel_url = os.getenv("VERCEL_URL", "").strip()
        if vercel_url:
            origins.append(f"https://{vercel_url}")
        prod_url = os.getenv("VERCEL_PROJECT_PRODUCTION_URL", "").strip()
        if prod_url:
            origins.append(f"https://{prod_url}")
        return list(dict.fromkeys(origins))

    class Config:
        env_file = ".env"
        case_sensitive = True

settings = Settings()
