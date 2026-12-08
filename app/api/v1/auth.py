from fastapi import APIRouter, Depends, status, HTTPException,Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database.dependencies import get_db
from app.validations.users import UserRegister, ForgotPasswordRequest, ResetPasswordRequest, ResendVerificationRequest

from sqlalchemy import select, func, update
from app.models.users import User
from app.models.roles import Role

from sqlalchemy.exc import IntegrityError
from app.core.security.hashed import hash_password

from app.responses.success_response import success_reponse
from datetime import datetime, timedelta, timezone
from app.core.security.tokens import generate_raw_token, hash_token
from app.models.emailVerification_token import EmailVerificationToken
from app.models.passwordReset_token import PasswordResetToken
from app.utils.email import send_verification_email, send_password_reset_email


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
        email=normalized_email,
        password_hash=hashed_password,
        roles=[default_role],
    )

    db.add(new_user)
    await db.flush()

    raw_token = generate_raw_token()
    verification_token = EmailVerificationToken(
        user_id=new_user.id,
        token_hash=hash_token(raw_token),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        is_resend=False,
    )

    db.add(verification_token)

    verification_link = (
    "http://localhost:8000/api/v1/auth/verify-email"
    f"?token={raw_token}"
    )


    await send_verification_email(
        recipient_email=new_user.email,
        verification_link=verification_link,
    )


    try:
        await db.commit()
        await db.refresh(new_user)
        await db.refresh(verification_token)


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

# this is call by register endpoint for verify email it is not call by users
@router.get("/verify-email")
async def verify_email(token:str = Query(...), db: AsyncSession = Depends(get_db)):
    token_hash = hash_token(token)

    result = await db.execute(select(EmailVerificationToken).where(EmailVerificationToken.token_hash == token_hash).with_for_update())

    verification_token = result.scalar_one_or_none()

    if verification_token is None:
        raise HTTPException(status_code=400, detail="Invalid verification token")

    if verification_token.used_at is not None:
        raise HTTPException(status_code=400, detail="Verification token has already been used")

    if verification_token.revoked_at is not None:
        raise HTTPException(status_code=400, detail="Verification token has been revoked")

    now = datetime.now(timezone.utc)
    expires_at = verification_token.expires_at

    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= now:
        raise HTTPException(
            status_code=400,
            detail="Verification token has expired"
        )

    user_result = await db.execute(select(User).where(User.id == verification_token.user_id))

    user = user_result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    user.email_verified_at = now # type: ignore
    verification_token.used_at = now

    await db.commit()

    return {
        "message":"Email verified successfully"
    }


@router.post("/forgot-password")
async def forgot_password(payload:ForgotPasswordRequest, db: AsyncSession = Depends(get_db)):
    normalized_email = str(payload.email).strip().lower()

    result = await db.execute(select(User).where(User.email == normalized_email))

    user = result.scalar_one_or_none()

    if user is None:
        return {
            "message": "If the email exists, a password reset link has been sent."
    }

    
    raw_token = generate_raw_token()

    reset_token = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        )

    db.add(reset_token)
    await db.commit()

    reset_link = (
        f"http://localhost:8000/api/v1/auth/reset-password"
        f"?token={raw_token}"
    )

    await send_password_reset_email(
            recipient_email=user.email, # type: ignore
            reset_link=reset_link,
        )

    return {
        "message":"If the email exists, a password reset link has been sent."
    }
    
# this is call by register endpoint for reset password it is not call by users
@router.post("/reset-password")
async def reset_password(payload:ResetPasswordRequest, db: AsyncSession = Depends(get_db)):
    token_hash = hash_token(payload.token)

    result = await db.execute(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash))

    reset_token = result.scalar_one_or_none()

    if reset_token is None:
        raise HTTPException(status_code=400, detail="Invalid reset token")
    
    if reset_token.used_at is not None:
        raise HTTPException(status_code=400, detail="Reset token already used")
    
    if reset_token.revoked_at is not None:
        raise HTTPException(status_code=400, detail="Reset token revoked")

    now = datetime.now(timezone.utc)
    expires_at = reset_token.expires_at
    
    if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
    
    if expires_at <= now:
            raise HTTPException(
                status_code=400,
                detail="reset token expired"
            )


    user_result = await db.execute(select(User).where(User.id == reset_token.user_id))

    user = user_result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    user.password_hash = hash_password(payload.new_password)
    user.password_change_at = datetime.now(timezone.utc) # type: ignore
    reset_token.used_at = datetime.now(timezone.utc)

    try:
        await db.commit()

    except:
        await db.rollback()

    return {
        "message":"password reset successfully"
    }
    
@router.post("/resend-verification")
async def resend_verification(payload:ResendVerificationRequest, db: AsyncSession = Depends(get_db)):

    email = str(payload.email).strip().lower()
    now = datetime.now(timezone.utc)
    one_hour_ago = now - timedelta(hours=1)

    result = await db.execute(select(User).where(User.email == email).with_for_update())

    user = result.scalar_one_or_none()

    if user is None or user.email_verified_at is not None:
        return {
            "message":"If the account exists, a verification email has been sent."
        }

    latest_result = await db.execute(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id, EmailVerificationToken.is_resend.is_(True),).order_by(EmailVerificationToken.created_at.desc()).limit(1)
    )

    latest_resend = latest_result.scalar_one_or_none()

    if latest_resend:
        latest_created = latest_resend.created_at
        if latest_created.tzinfo is None:
            latest_created = latest_created.replace(tzinfo=timezone.utc)

        retry_after = 59 - int((now - latest_created).total_seconds())

        if retry_after > 0:
            raise HTTPException(
                status_code=429,
                detail=f"Please wait {retry_after} seconds before requesting another email",
                headers={"Retry-After": str(retry_after)}
            )


    count_result = await db.execute(select(func.count(EmailVerificationToken.id)).where(EmailVerificationToken.user_id == user.id, EmailVerificationToken.is_resend.is_(True),EmailVerificationToken.created_at >= one_hour_ago,))

    resend_count = count_result.scalar_one()

    if resend_count >= 5:
        raise HTTPException(
            status_code=429,
            detail="Maximum resend request reached. Try again later"
        )

    await db.execute(update(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id, EmailVerificationToken.used_at.is_(None), EmailVerificationToken.revoked_at.is_(None)).values(revoked_at=now))

    raw_token = generate_raw_token()

    verification_token = EmailVerificationToken(user_id=user.id, token_hash=hash_token(raw_token), expires_at=now + timedelta(minutes=15), is_resend=True)

    db.add(verification_token)
    await db.commit()

    verification_link = (
        "http://localhost:8000/api/v1/auth/verify-email"
        f"?token={raw_token}"
    )

    await send_verification_email(
        recipient_email=user.email,
        verification_link=verification_link,
    )

    return {
        "message":"If the account exists, a verification email has been sent."
    }

