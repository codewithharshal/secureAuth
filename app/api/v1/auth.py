from fastapi import APIRouter, Depends, status, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database.dependencies import get_db
from app.validations.users import UserRegister

from sqlalchemy import select
from app.models.users import User
from app.models.roles import Role

from sqlalchemy.exc import IntegrityError
from app.core.security.hashed import hash_password

from app.responses.success_response import success_reponse


router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister, db: AsyncSession = Depends(get_db)):

    normalized_email = str(payload.email).strip().lower()

    result = await db.execute(select(User).where(User.email == normalized_email))

    existing_user = result.scalar_one_or_none()

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already register",
        )

    result = await db.execute(select(Role).where(Role.name == "user"))

    default_role = result.scalar_one_or_none()

    if default_role is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Default user role is not configure"
        )

    hashed_password = hash_password(payload.password)

    new_user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hashed_password,
        roles=[default_role],
    )

    db.add(new_user)

    try:
        await db.commit()
        await db.refresh(new_user)

    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already register"
        )

    return success_reponse(
        message="Registration successfully",
        status_code=status.HTTP_201_CREATED,
        data={
            "id": new_user.id,
            "email":new_user.email,
            "full_name":new_user.full_name,
        }

    )