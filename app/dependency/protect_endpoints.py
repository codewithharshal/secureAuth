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

async def get_current_user(
        token: str = Depends(oauth2_schema),
        db: AsyncSession = Depends(get_db),
) -> User:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate":"Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            setting.jwt_secret,
            algorithms=[setting.jwt_algorithm]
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

    result = await db.execute(select(User).where(User.id == user_id))

    user = result.scalar_one_or_none()

    if user is None or not user.is_Active:
        raise credentials_error

    session_result = await db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
    )

    session = session_result.scalar_one_or_none()

    if session is None:
        raise credentials_error

    return user