from dotenv import load_dotenv
from dataclasses import dataclass
import os

load_dotenv(".env.dev")

@dataclass(frozen=True)
class Setting:
    database_url = os.getenv("DB_URL", "")
    resend = os.getenv("RESEND_API", "")

    jwt_secret:str = os.getenv("JWT_SECRET","")
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")

    access_token_minutes: int = int(os.getenv("ACCESS_TOKEN_MINUTES", "15"))
    refresh_token_days:int = int(os.getenv("REFRESH_TOKEN_DAYS","7"))


setting = Setting()