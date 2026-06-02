from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "Security Toolbox"
    environment: str = Field(default="development")
    allowed_origins: list[str] = Field(default=["http://localhost:5173"])
    max_upload_size_bytes: int = 10 * 1024 * 1024
    max_scan_ports: int = 2048
    max_scan_workers: int = 100
    default_timeout_seconds: float = 1.0
    model_config = SettingsConfigDict(env_file=".env", env_prefix="ST_")

@lru_cache
def get_settings() -> Settings:
    return Settings()
