import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
import uuid
import jwt
import bcrypt
from app.core.config import settings

def _derive_enc_keys() -> tuple[bytes, bytes]:
    master = hashlib.sha256(f"{settings.SECRET_KEY}:contact-vault".encode("utf-8")).digest()
    enc_key = hashlib.sha256(master + b"enc").digest()
    mac_key = hashlib.sha256(master + b"mac").digest()
    return enc_key, mac_key

def encrypt_contact_value(plaintext: str | None) -> str | None:
    """Encrypts sensitive user contact fields (email/mobile) using authenticated stream encryption."""
    if not plaintext:
        return None
    enc_key, mac_key = _derive_enc_keys()
    nonce = os.urandom(16)
    data = plaintext.encode("utf-8")
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(data):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        keystream.extend(block)
        counter += 1
    cipher = bytes(b ^ k for b, k in zip(data, keystream[: len(data)]))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")

def decrypt_contact_value(token: str | None) -> str | None:
    """Decrypts and verifies authenticated contact values."""
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if len(raw) < 48:
            return None
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        enc_key, mac_key = _derive_enc_keys()
        expected_tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        keystream = bytearray()
        counter = 0
        while len(keystream) < len(cipher):
            block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
            keystream.extend(block)
            counter += 1
        plain = bytes(b ^ k for b, k in zip(cipher, keystream[: len(cipher)]))
        return plain.decode("utf-8")
    except Exception:
        return None

def mask_email(email: str | None) -> str | None:
    if not email or "@" not in email:
        return None
    local, domain = email.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"

def mask_phone(phone: str | None) -> str | None:
    if not phone:
        return None
    digits = "".join(ch for ch in phone if ch.isdigit())
    if len(digits) < 4:
        return "***"
    return f"***-***-{digits[-4:]}"

def hash_password(password: str) -> str:
    """Hashes a password with salt using bcrypt."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8")
        )
    except Exception:
        return False

def create_access_token(subject: str | int, role: str, expires_delta: timedelta | None = None) -> tuple[str, str]:
    """
    Creates a signed JWT access token.
    Returns (token_string, jti).
    """
    jti = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload = {
        "sub": str(subject),
        "role": role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    encoded_jwt = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt, jti

def decode_access_token(token: str) -> dict | None:
    """Decodes and validates a JWT token."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except jwt.PyJWTError:
        return None
