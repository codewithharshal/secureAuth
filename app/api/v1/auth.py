from fastapi import APIRouter, Depends, status, HTTPException,Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database.dependencies import get_db
from app.validations.users import UserRegister, ForgotPasswordRequest, ResetPasswordRequest, ResendVerificationRequest, LoginRequest,  TokenResponse, RefreshTokenRequest, SessionResponse

from sqlalchemy import select, func, update
from app.models.users import User
from app.models.roles import Role
from app.models.user_sessions import UserSession
from app.models.referesh_token import RefreshToken

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from app.core.security.hashed import DUMMY_PASSWORD_HASH, hash_password, verify_password

from app.responses.success_response import success_reponse
from datetime import datetime, timedelta, timezone
from app.core.security.tokens import generate_raw_token, hash_token, create_acces_token, refresh_token_is_reused
from app.models.emailVerification_token import EmailVerificationToken
from app.models.passwordReset_token import PasswordResetToken
from app.utils.email import send_verification_email, send_password_reset_email
from app.core.config.settings import setting
from app.dependency.protect_endpoints import get_current_user, get_current_session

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

    session_result = await db.execute(
        select(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .with_for_update()
    )
    for user_session in session_result.scalars().all():
        await _revoke_session(db, user_session, now)

    try:
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to reset password",
        )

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


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    # 1. Normalize the email
    normalized_email = str(payload.email).strip().lower()

    # 2. Find the user
    result = await db.execute(
        select(User).where(User.email == normalized_email)
    )

    user = result.scalar_one_or_none()

    # 3. Check user and password
    password_hash_to_check = user.password_hash if user else DUMMY_PASSWORD_HASH

    if not verify_password(payload.password, password_hash_to_check):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 4. Check whether the account is active
    if not user.is_Active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive",
        )

    # 5. Check whether the email is verified
    if user.email_verified_at is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email address is not verified",
        )

    now = datetime.now(timezone.utc)

    # 6. Create an authentication session
    #
    # The raw value is never stored. Only its SHA-256 hash is used
    # as the session ID.
    raw_session_id = generate_raw_token()
    session_id = hash_token(raw_session_id)

    session_expires_at = now + timedelta(
        days=setting.refresh_token_days
    )

    user_session = UserSession(
        id=session_id,
        user_id=user.id,
        created_at=now,
        last_used_at=now,
        expires_at=session_expires_at,
        user_agent=request.headers.get("user-agent"),
    )

    db.add(user_session)

    # 7. Generate the access token
    access_token, expires_in = create_acces_token(
        user_id=user.id,
        session_id=session_id,
    )

    # 8. Generate the refresh token
    raw_refresh_token = generate_raw_token()

    # 9. Save only the refresh-token hash
    refresh_token = RefreshToken(
        session_id=session_id,
        token_hash=hash_token(raw_refresh_token),
        expires_at=session_expires_at,
    )

    db.add(refresh_token)

    await db.commit()

    # 10. Return token information
    return TokenResponse(
        token_type="bearer",
        access_token=access_token,
        refresh_token=raw_refresh_token,
        expires_at=expires_in,
        session_id=session_id,
    )



@router.get("/me")
async def get_me(
    current_user: User = Depends(get_current_user),
):
    return {
        "id": current_user.id,
        "email": current_user.email,
        "full_name": current_user.full_name,
    }


@router.post("/logout")
async def logout(
    payload: RefreshTokenRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke the session represented by the supplied refresh token.

    The access token authenticates the caller, while the refresh token
    identifies the one device/session to log out. All refresh tokens for that
    session are revoked, so a token from the logged-out device cannot be used
    again. Other sessions belonging to the user remain active.
    """
    now = datetime.now(timezone.utc)
    token_hash = hash_token(payload.refresh_token)

    result = await db.execute(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .with_for_update()
    )
    refresh_token = result.scalar_one_or_none()

    if refresh_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    session_result = await db.execute(
        select(UserSession)
        .where(UserSession.id == refresh_token.session_id)
        .with_for_update()
    )
    user_session = session_result.scalar_one_or_none()

    if user_session is None or user_session.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session",
        )

    await _revoke_session(db, user_session, now)

    await db.commit()

    return {"message": "Logged out successfully"}


async def _revoke_session(
    db: AsyncSession,
    user_session: UserSession,
    revoked_at: datetime,
) -> None:
    user_session.revoked_at = revoked_at
    await db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.session_id == user_session.id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=revoked_at)
    )


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(
    current_user: User = Depends(get_current_user),
    current_session: UserSession = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
):
    """List the user's active sessions, newest first."""
    result = await db.execute(
        select(UserSession)
        .where(
            UserSession.user_id == current_user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > datetime.now(timezone.utc),
        )
        .order_by(UserSession.last_used_at.desc())
    )

    return [
        SessionResponse(
            session_id=session.id,
            user_agent=session.user_agent,
            created_at=session.created_at,
            last_used_at=session.last_used_at,
            expires_at=session.expires_at,
            is_current=session.id == current_session.id,
        )
        for session in result.scalars().all()
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke one session belonging to the authenticated user."""
    result = await db.execute(
        select(UserSession)
        .where(
            UserSession.id == session_id,
            UserSession.user_id == current_user.id,
        )
        .with_for_update()
    )
    user_session = result.scalar_one_or_none()

    if user_session is None:
        raise HTTPException(status_code=404, detail="Session not found")

    await _revoke_session(db, user_session, datetime.now(timezone.utc))
    await db.commit()

    return {"message": "Session revoked successfully", "session_id": session_id}


@router.post("/sessions/revoke-others")
async def revoke_other_sessions(
    current_user: User = Depends(get_current_user),
    current_session: UserSession = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
):
    """Revoke every active session except the one used for this request."""
    result = await db.execute(
        select(UserSession)
        .where(
            UserSession.user_id == current_user.id,
            UserSession.id != current_session.id,
            UserSession.revoked_at.is_(None),
        )
        .with_for_update()
    )
    sessions = result.scalars().all()
    now = datetime.now(timezone.utc)

    for user_session in sessions:
        await _revoke_session(db, user_session, now)

    await db.commit()
    return {"message": "Other sessions revoked successfully", "revoked_count": len(sessions)}


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Revoke every active session and its refresh tokens for this user."""
    result = await db.execute(
        select(UserSession)
        .where(
            UserSession.user_id == current_user.id,
            UserSession.revoked_at.is_(None),
        )
        .with_for_update()
    )
    sessions = result.scalars().all()
    now = datetime.now(timezone.utc)

    for user_session in sessions:
        await _revoke_session(db, user_session, now)

    await db.commit()
    return {"message": "All sessions revoked successfully", "revoked_count": len(sessions)}

@router.post(
    "/refresh",
    response_model=TokenResponse,
)
async def refresh_access_token(
    payload: RefreshTokenRequest,
    db: AsyncSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)

    token_hash = hash_token(payload.refresh_token)

    # Lock the token row so two concurrent requests cannot rotate
    # the same refresh token at the same time.
    result = await db.execute(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .with_for_update()
    )

    old_token = result.scalar_one_or_none()

    if old_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    # Find and lock the associated session.
    session_result = await db.execute(
        select(UserSession)
        .where(UserSession.id == old_token.session_id)
        .with_for_update()
    )

    user_session = session_result.scalar_one_or_none()

    if user_session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session",
        )

    # A used, revoked, or replaced token is being reused.
    token_was_reused = refresh_token_is_reused(old_token)

    if token_was_reused:
        # Reuse is serious: revoke the complete session.
        user_session.revoked_at = now

        await db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.session_id == user_session.id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected",
        )

    # Normalize a database datetime if the driver returns it as naive.
    token_expires_at = old_token.expires_at

    if token_expires_at.tzinfo is None:
        token_expires_at = token_expires_at.replace(
            tzinfo=timezone.utc
        )

    if token_expires_at <= now:
        old_token.revoked_at = now
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired",
        )

    # Check that the session itself is still valid.
    session_expires_at = user_session.expires_at

    if session_expires_at.tzinfo is None:
        session_expires_at = session_expires_at.replace(
            tzinfo=timezone.utc
        )

    if (
        user_session.revoked_at is not None
        or session_expires_at <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or revoked",
        )

    # Load the user.
    user_result = await db.execute(
        select(User).where(User.id == user_session.user_id)
    )

    user = user_result.scalar_one_or_none()

    if user is None or not user.is_Active:
        user_session.revoked_at = now
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive",
        )

    # Mark the old refresh token as consumed.
    old_token.used_at = now

    # Generate a completely new refresh token.
    raw_new_refresh_token = generate_raw_token()

    new_token = RefreshToken(
        session_id=user_session.id,
        token_hash=hash_token(raw_new_refresh_token),
        expires_at=user_session.expires_at,
    )

    db.add(new_token)

    # The new token needs an ID before linking the old token to it.
    await db.flush()

    # Link old token -> replacement token.
    old_token.replaced_by_id = new_token.id

    user_session.last_used_at = now

    # Create a new short-lived access token.
    access_token, expires_in = create_acces_token(
        user_id=user.id,
        session_id=user_session.id,
    )

    await db.commit()

    return TokenResponse(
        token_type="bearer",
        access_token=access_token,
        refresh_token=raw_new_refresh_token,
        expires_at=expires_in,
        session_id=user_session.id,
    )

