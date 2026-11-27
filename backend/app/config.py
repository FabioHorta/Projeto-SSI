
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

ROOT_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"

class Settings(BaseSettings):
    postgres_db: str
    postgres_user: str
    postgres_password: str
    postgres_port: int = 55432
    minio_root_user: str = ""
    minio_root_password: str = ""
    minio_api_port: int = 9000
    minio_console_port: int = 9001

    postgres_host: str = "localhost"
    jwt_secret_key: SecretStr
    access_token_expires_seconds: int = Field(default=1800, gt=0)
    session_idle_timeout_seconds: int = Field(default=900, gt=0)        # 15 min
    session_absolute_timeout_seconds: int = Field(default=28800, gt=0)  # 8 h
    session_touch_interval_seconds: int = Field(default=60, gt=0)
    session_cookie_name: str = "__Host-session"
    public_origin: str = "http://localhost:8000"

    model_config = SettingsConfigDict(
        env_file=ROOT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("jwt_secret_key")
    @classmethod
    def jwt_secret_must_be_strong(cls, secret: SecretStr) -> SecretStr:
        if len(secret.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("JWT_SECRET_KEY must contain at least 32 bytes")
        return secret

    @property
    def sqlalchemy_url(self) -> URL:
        """Build one lossless connection URL for runtime, migrations and test helpers."""
        return URL.create('postgresql+psycopg', username=self.postgres_user,
                          password=self.postgres_password, host=self.postgres_host,
                          port=self.postgres_port, database=self.postgres_db)

    @property
    def database_url(self) -> str:
        return self.sqlalchemy_url.render_as_string(hide_password=False)

    @field_validator("public_origin")
    @classmethod
    def public_origin_must_be_a_bare_origin(cls, value: str) -> str:
        parts = urlsplit(value.strip())
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("PUBLIC_ORIGIN must look like https://host[:port]")
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ValueError("PUBLIC_ORIGIN must not contain a path, query or fragment")
        return f"{parts.scheme}://{parts.netloc}".lower()

    @model_validator(mode="after")
    def idle_must_not_exceed_absolute(self):
        if self.session_idle_timeout_seconds > self.session_absolute_timeout_seconds:
            raise ValueError("idle timeout must not exceed the absolute timeout")
        if self.session_touch_interval_seconds >= self.session_idle_timeout_seconds:
            raise ValueError("session touch interval must be below the idle timeout")
        return self

settings = Settings()
