"""Runtime configuration loaded from environment variables or .env."""

from __future__ import annotations

import logging
from pathlib import Path
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BASE_DIR = Path(__file__).resolve().parent.parent
_DEFAULT_DEV_TOKEN = "apf-local-dev-token-change-me"


class Settings(BaseSettings):
    """Typed configuration for the localhost privacy firewall engine."""

    model_config = SettingsConfigDict(
        env_file=str(_BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    firewall_host: str = Field(default="127.0.0.1", alias="FIREWALL_HOST")
    firewall_port: int = Field(default=8765, alias="FIREWALL_PORT")
    local_auth_token: str = Field(default=_DEFAULT_DEV_TOKEN, alias="LOCAL_AUTH_TOKEN")
    max_pdf_size_mb: int = Field(default=25, ge=1, le=200, alias="MAX_PDF_SIZE_MB")
    max_pdf_pages: int = Field(default=200, ge=1, le=2000, alias="MAX_PDF_PAGES")
    entropy_threshold: float = Field(default=4.2, ge=2.5, le=8.0, alias="ENTROPY_THRESHOLD")
    min_entropy_token_length: int = Field(default=20, ge=8, le=128, alias="MIN_ENTROPY_TOKEN_LENGTH")
    entropy_context_window: int = Field(default=120, ge=20, le=500, alias="ENTROPY_CONTEXT_WINDOW")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    @field_validator("firewall_host")
    @classmethod
    def enforce_loopback_host(cls, value: str) -> str:
        """Ensure the engine binds strictly to a loopback interface."""
        normalized = value.strip().lower()
        if normalized not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(
                f"Refusing non-loopback host '{value}'. Local engine must bind to 127.0.0.1."
            )
        return "127.0.0.1" if normalized == "localhost" else normalized

    @field_validator("local_auth_token")
    @classmethod
    def validate_token_non_empty(cls, value: str) -> str:
        """Reject empty auth tokens."""
        stripped = value.strip()
        if not stripped:
            raise ValueError("LOCAL_AUTH_TOKEN must not be empty.")
        return stripped

    @property
    def max_pdf_size_bytes(self) -> int:
        return self.max_pdf_size_mb * 1024 * 1024

    @property
    def is_default_dev_token(self) -> bool:
        return self.local_auth_token == _DEFAULT_DEV_TOKEN


def get_settings() -> Settings:
    """Return a freshly loaded Settings instance."""
    settings = Settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return settings
