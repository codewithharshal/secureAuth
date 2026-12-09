from datetime import datetime, timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
import jwt
from jwt import InvalidTokenError
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database.dependencies import get_db
from app.models.users import User
from app.models.user_sessions import UserSession
from app.core.config.settings import setting
from sqlalchemy import select

oauth2_schema = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/login"
)

def _credentials_error() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate":"Bearer"},
    )


def _decode_access_token(token: str) -> tuple[int, str]:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate":"Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            setting.jwt_secret,
            algorithms=[setting.jwt_algorithm],
            issuer=setting.jwt_issuer,
            audience=setting.jwt_audience,
            options={"require": ["sub", "sid", "type", "iss", "aud", "iat", "exp"]},
        )

        if payload.get("type") != "access":
            raise credentials_error

        user_id = payload.get("sub")
        session_id = payload.get("sid")

        if user_id is None or session_id is None:
            raise credentials_error

        user_id = int(user_id)

    except (InvalidTokenError, ValueError, TypeError):
        raise credentials_error

    return user_id, session_id


async def get_current_session(
        token: str = Depends(oauth2_schema),
        db: AsyncSession = Depends(get_db),
) -> UserSession:
    user_id, session_id = _decode_access_token(token)

    result = await db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
    )
    session = result.scalar_one_or_none()

    if session is None:
        raise _credentials_error()

    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= datetime.now(timezone.utc):
        raise _credentials_error()

    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalar_one_or_none()

    if user is None or not user.is_Active:
        raise _credentials_error()

    return session


async def get_current_user(
        current_session: UserSession = Depends(get_current_session),
        db: AsyncSession = Depends(get_db),
) -> User:
    result = await db.execute(select(User).where(User.id == current_session.user_id))

    user = result.scalar_one_or_none()

    if user is None or not user.is_Active:
        raise _credentials_error()

    return user
