from enum import Enum


class AuthEventType(str, Enum):
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"

    PASSWORD_CHANGED = "password_changed"
    PASSWORD_RESET_REQUESTED = "password_reset_requested"
    PASSWORD_RESET_COMPLETED = "password_reset_completed"

    EMAIL_VERIFIED = "email_verified"

    SESSION_REVOKED = "session_revoked"
    REFRESH_TOKEN_REUSE = "refresh_token_reuse_detected"
