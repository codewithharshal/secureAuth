from dotenv import load_dotenv
from dataclasses import dataclass
import os

load_dotenv(".env.dev")

@dataclass(frozen=True)
class Setting:
    database_url: str = os.getenv("DB_URL", "")
    resend: str = os.getenv("RESEND_API", "")

    jwt_secret: str = os.getenv("JWT_SECRET", "")
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    jwt_issuer: str = os.getenv("JWT_ISSUER", "secureauth")
    jwt_audience: str = os.getenv("JWT_AUDIENCE", "secureauth-api")
    environment: str = os.getenv("APP_ENV", "development").lower()

    access_token_minutes: int = int(os.getenv("ACCESS_TOKEN_MINUTES", "15"))
    refresh_token_days: int = int(os.getenv("REFRESH_TOKEN_DAYS", "7"))

    def __post_init__(self) -> None:
        if self.jwt_algorithm not in {"HS256", "HS384", "HS512"}:
            raise ValueError("JWT_ALGORITHM must be HS256, HS384, or HS512")

        if self.environment in {"production", "prod"}:
            if len(self.jwt_secret) < 32 or self.jwt_secret.startswith("replace-this"):
                raise ValueError("JWT_SECRET must be a strong, production secret")

        if self.access_token_minutes <= 0 or self.refresh_token_days <= 0:
            raise ValueError("Token lifetimes must be positive")


setting = Setting()
