from sqlalchemy import Boolean, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database.base import Base
from app.models.token_base import TokenFieldsMixin


class EmailVerificationToken(TokenFieldsMixin, Base):
    __tablename__ = "email_verification_tokens"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    is_resend: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
