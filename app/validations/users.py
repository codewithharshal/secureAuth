from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator


class UserRegister(BaseModel):
    full_name: str = Field(min_length=3, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("full_name", mode="before")
    @classmethod
    def validate_full_name(cls, value:str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Full name cannot be empty")

        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        if value.strip() != value:
            raise ValueError("Password must not start or end with space")

        return value


class UserRegisterResponse(BaseModel):
    id:int
    email:EmailStr
    full_name:str

class ForgotPasswordRequest(BaseModel):
    email:EmailStr

class ResetPasswordRequest(BaseModel):
    token:str
    new_password: str = Field(min_length=8, max_length=128)

class ResendVerificationRequest(BaseModel):
    email: EmailStr

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password(cls, values: str) -> str:
        if values.strip() != values:
            raise ValueError("Password must not be empty")
        return values

class TokenResponse(BaseModel):
    token_type:str
    access_token:str
    refresh_token:str
    expires_at:int
    session_id:str

class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=20)


class SessionResponse(BaseModel):
    session_id: str
    user_agent: str | None
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    is_current: bool
