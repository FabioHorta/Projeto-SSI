"""Strict auth-only demo entrypoint; separate from the full storage/KMS container guard."""

import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from ipaddress import ip_address

FIELDS = {"PUBLIC_ORIGIN", "POSTGRES_PASSWORD", "JWT_SECRET_KEY", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET"}


def validate_values(values):
    """Reject inherited/admin options and force the isolated auth-only settings."""
    if (
        not FIELDS <= set(values)
        or set(values) - FIELDS - {"DEMO_PROXY_IP"}
        or any(not isinstance(v, str) or not v or len(v) > 4096 or any(c.isspace() for c in v) for v in values.values())
    ):
        raise ValueError("Incomplete or unknown demo settings.")
    origin = values["PUBLIC_ORIGIN"]
    if not re.fullmatch(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+", origin):
        raise ValueError("Exact public HTTPS origin required.")
    if urlsplit(origin).hostname == "localhost" or re.fullmatch(r"https://[0-9.]+", origin):
        raise ValueError("Public DNS origin required.")
    if any(len(values[key]) < 32 for key in ("POSTGRES_PASSWORD", "JWT_SECRET_KEY", "OIDC_CLIENT_SECRET")):
        raise ValueError("Independent generated demo credentials required.")
    if "DEMO_PROXY_IP" in values and not ip_address(values["DEMO_PROXY_IP"]).is_private:
        raise ValueError("An exact private ingress address is required.")
    return dict(values) | {
        "POSTGRES_DB": "cloud_shared_demo",
        "POSTGRES_USER": "cloud_demo_app",
        "POSTGRES_HOST": "demo-db",
        "POSTGRES_PORT": "5432",
        "OIDC_ENABLED": "true",
        "OIDC_ALLOW_INSECURE_LOOPBACK": "false",
        "OIDC_ISSUER": origin + "/identity/application/o/ssi-shared-demo/",
        "FILE_SERVICE_ENABLED": "false",
        "ALLOW_PASSWORD_PROTOTYPE": "false",
    }


def read_values(path):
    """Read a bounded, duplicate-free secret file without replaying values in errors."""
    with Path(path).open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Demo settings exceed bound.")
    values = {}
    for line in raw.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise ValueError("Invalid demo settings.")
        values[key] = value
    return validate_values(values)


def main():
    values = read_values("/run/secrets/shared-demo-backend.env")
    proxy_ip = values.pop("DEMO_PROXY_IP", None)
    for key in list(os.environ):
        if key.startswith(("POSTGRES_", "OIDC_", "MINIO_", "KMS_", "JWT_", "SESSION_", "UPLOAD_")) or key in {
            "BACKEND_ENV_FILE",
            "PUBLIC_ORIGIN",
            "FILE_SERVICE_ENABLED",
            "ALLOW_PASSWORD_PROTOTYPE",
        }:
            del os.environ[key]
    os.environ.update(values)
    forwarding = ["--proxy-headers", "--forwarded-allow-ips", proxy_ip] if proxy_ip else ["--no-proxy-headers"]
    os.execv(
        sys.executable,
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "0.0.0.0",
            "--port",
            "8000",
            "--no-access-log",
            *forwarding,
        ],
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Shared authentication demo prerequisites failed; credentials withheld.", file=sys.stderr)
        sys.exit(1)
