from dotenv import load_dotenv
from dataclasses import dataclass
import os

load_dotenv("./env.dev")

@dataclass(frozen=True)
class Setting:
    database_url = os.getenv("DB_URL", "")
    resend = os.getenv("RESEND_API", "")


setting = Setting()