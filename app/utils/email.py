import logging


logger = logging.getLogger(__name__)


async def send_verification_email(
    recipient_email: str,
    verification_link: str,
) -> None:
    # Never log the link: it contains a bearer token.
    logger.info("Verification email requested for %s", recipient_email)


async def send_password_reset_email(
    recipient_email: str,
    reset_link: str,
) -> None:
    # Never log the link: it contains a bearer token.
    logger.info("Password reset email requested for %s", recipient_email)


'''
uv add "resend[async]"
RESEND_API=re_your_api_key
import resend

from app.core.config.settings import setting


resend.api_key = setting.resend


async def send_verification_email(
    recipient_email: str,
    verification_link: str,
) -> None:
    params = {
        "from": "onboarding@resend.dev",
        "to": [recipient_email],
        "subject": "Verify your account",
        "html": f"""
            <h2>Verify your account</h2>
            <p>Click the link below to verify your email:</p>
            <a href="{verification_link}">Verify email</a>
            <p>This link expires in one hour.</p>
        """,
    }

    await resend.Emails.send_async(params)

    
async def send_password_reset_email(
    recipient_email: str,
    reset_link: str,
) -> None:
    params = {
        "from": "onboarding@resend.dev",
        "to": [recipient_email],
        "subject": "Reset your password",
        "html": f"""
            <h2>Reset your password</h2>
            <p>Click below to choose a new password:</p>
            <a href="{reset_link}">Reset password</a>
            <p>This link expires in 30 minutes.</p>
        """,
    }

    await resend.Emails.send_async(params)
'''
