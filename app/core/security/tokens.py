import hashlib
import secrets
import jwt
from datetime import datetime, timezone, timedelta
from app.core.config.settings import setting

def generate_raw_token() -> str:
    return secrets.token_urlsafe(32)

def hash_token(raw_token:str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def refresh_token_is_reused(token) -> bool:
    """Return whether a refresh token has already been consumed or revoked."""
    return (
        token.used_at is not None
        or token.revoked_at is not None
        or token.replaced_by_id is not None
    )

def create_acces_token(*, user_id:int, session_id:str,) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=setting.access_token_minutes)

    payload = {
        "sub":str(user_id),
        "sid":session_id,
        "type":"access",
        "iss": setting.jwt_issuer,
        "aud": setting.jwt_audience,
        "iat":now,
        "exp":expires_at
    }

    token = jwt.encode(
        payload,
        setting.jwt_secret,
        algorithm=setting.jwt_algorithm,
    )

    return token, setting.access_token_minutes * 60

