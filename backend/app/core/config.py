import os
import secrets
from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


_EPHEMERAL_JWT_SECRET = secrets.token_urlsafe(32)


class Settings(BaseSettings):
    APP_NAME: str = "VulnTrack SaaS API"
    API_V1_PREFIX: str = "/api/v1"
    MONGODB_URI: str = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
    MONGODB_DB_NAME: str = os.getenv("MONGODB_DB_NAME", "vulntrack_saas")
    JWT_SECRET: str = os.getenv("JWT_SECRET") or _EPHEMERAL_JWT_SECRET
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "120"))
    CORS_ORIGINS: str = os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    NMAP_PATH: str = os.getenv("NMAP_PATH", "nmap")
    SCAN_TIMEOUT_SECONDS: int = int(os.getenv("SCAN_TIMEOUT_SECONDS", "45"))
    ENABLE_PRIVATE_NETWORK_SCANS: bool = os.getenv("ENABLE_PRIVATE_NETWORK_SCANS", "false").lower() == "true"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
