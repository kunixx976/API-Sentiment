import os

from dotenv import load_dotenv

load_dotenv()


class Settings:
    database_url = os.getenv("DATABASE_URL", "sqlite:///./api_sentinel.db")
    jwt_secret = os.getenv("JWT_SECRET", "")
    jwt_expire_minutes = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))
    admin_username = os.getenv("ADMIN_USERNAME", "")
    admin_password = os.getenv("ADMIN_PASSWORD", "")
    cors_origins = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
        if origin.strip()
    ]

    def validate(self) -> None:
        if len(self.jwt_secret) < 32 or self.jwt_secret == "replace-with-a-long-random-secret-before-starting":
            raise RuntimeError("Set JWT_SECRET to a random value of at least 32 characters.")
        if not self.admin_username or not self.admin_password:
            raise RuntimeError("Set ADMIN_USERNAME and ADMIN_PASSWORD before starting API Sentinel.")
        if len(self.admin_password) < 12:
            raise RuntimeError("ADMIN_PASSWORD must contain at least 12 characters.")
        if self.jwt_expire_minutes < 1:
            raise RuntimeError("JWT_EXPIRE_MINUTES must be a positive integer.")


settings = Settings()
