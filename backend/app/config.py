from pathlib import Path
import os
from ipaddress import ip_address
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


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
    session_idle_timeout_seconds: int = Field(default=900, gt=0)  # 15 min
    session_absolute_timeout_seconds: int = Field(default=28800, gt=0)  # 8 h
    session_touch_interval_seconds: int = Field(default=60, gt=0)
    session_cookie_name: str = "__Host-session"
    public_origin: str = "http://localhost:8000"
    allow_password_prototype: bool = False
    oidc_enabled: bool = False
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None
    oidc_allow_insecure_loopback: bool = False
    oidc_ca_file: Path | None = None
    file_service_enabled: bool = False
    minio_endpoint: str | None = None
    minio_bucket: str | None = None
    minio_access_key: str | None = None
    minio_secret_key: SecretStr | None = None
    minio_ca_bundle: Path | None = None
    kms_endpoint: str | None = None
    kms_ca_file: Path | None = None
    kms_runtime_profile: Path | None = None
    upload_lease_seconds: int | None = Field(default=None, ge=30, le=600)
    upload_max_pending: int | None = Field(default=None, ge=1, le=100)
    upload_max_active: int | None = Field(default=None, ge=1, le=10000)

    model_config = SettingsConfigDict(
        env_file=os.environ.get("BACKEND_ENV_FILE"),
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
        return URL.create(
            "postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def database_url(self) -> str:
        return self.sqlalchemy_url.render_as_string(hide_password=False)

    @field_validator("public_origin")
    @classmethod
    def public_origin_must_be_a_bare_origin(cls, value: str) -> str:
        parts = urlsplit(value.strip())
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            raise ValueError("PUBLIC_ORIGIN must look like https://host[:port]")
        if parts.scheme == "http" and not _loopback(parts.hostname):
            raise ValueError("HTTP origins are limited to loopback development")
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ValueError("PUBLIC_ORIGIN must not contain a path, query or fragment")
        return f"{parts.scheme}://{parts.netloc}".lower()

    @model_validator(mode="after")
    def idle_must_not_exceed_absolute(self):
        if self.session_idle_timeout_seconds > self.session_absolute_timeout_seconds:
            raise ValueError("idle timeout must not exceed the absolute timeout")
        if self.session_touch_interval_seconds >= self.session_idle_timeout_seconds:
            raise ValueError("session touch interval must be below the idle timeout")
        if self.oidc_enabled:
            if not self.oidc_issuer or not self.oidc_client_id or not self.oidc_client_id.strip():
                raise ValueError("OIDC issuer and client ID are required when enabled")
            issuer = urlsplit(self.oidc_issuer)
            if (
                not issuer.hostname
                or issuer.username
                or issuer.password
                or issuer.query
                or issuer.fragment
                or not (
                    issuer.scheme == "https"
                    or (issuer.scheme == "http" and self.oidc_allow_insecure_loopback and _loopback(issuer.hostname))
                )
            ):
                raise ValueError("A reviewed HTTPS OIDC issuer is required")
        if self.file_service_enabled:
            required = (
                self.minio_endpoint,
                self.minio_bucket,
                self.minio_access_key,
                self.minio_secret_key,
                self.minio_ca_bundle,
                self.kms_endpoint,
                self.kms_ca_file,
                self.kms_runtime_profile,
                self.upload_lease_seconds,
                self.upload_max_pending,
                self.upload_max_active,
            )
            if not all(required) or self.postgres_user != "cloud_app" or self.minio_access_key != "cloud_app_storage":
                raise ValueError("Explicit restricted file-service credentials, limits and CA paths are required")
            for endpoint in (self.minio_endpoint, self.kms_endpoint):
                parts = urlsplit(endpoint)
                if (
                    parts.scheme != "https"
                    or not parts.hostname
                    or parts.username
                    or parts.password
                    or parts.query
                    or parts.fragment
                    or parts.path not in {"", "/"}
                ):
                    raise ValueError("File-service dependencies require HTTPS endpoint origins")
            if not all(
                path.is_absolute() for path in (self.minio_ca_bundle, self.kms_ca_file, self.kms_runtime_profile)
            ):
                raise ValueError("File-service runtime paths must be absolute")
        return self


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


settings = Settings()
