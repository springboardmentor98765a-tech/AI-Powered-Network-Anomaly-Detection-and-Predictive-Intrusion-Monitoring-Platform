from datetime import datetime, timedelta, timezone
import jwt
from uuid import uuid4
from pwdlib import PasswordHash
from .config import settings

password_hash = PasswordHash.recommended()

def hash_password(password: str) -> str:
    return password_hash.hash(password)

def verify_password(password: str, hashed: str) -> bool:
    return password_hash.verify(password, hashed)

def create_access_token(subject: str) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_minutes)
    payload = {"sub": subject, "exp": expires, "iat": datetime.now(timezone.utc), "jti": uuid4().hex, "iss": "netshield", "aud": "netshield-web"}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)

def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm], issuer="netshield", audience="netshield-web", options={"require": ["sub", "exp", "iat", "jti", "iss", "aud"]})
