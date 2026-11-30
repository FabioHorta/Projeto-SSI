"""Exclusive protected credentials/certificates for the approved isolated demo."""

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from shared_demo_config import checked_origin, nginx_config


def helpers():
    spec = importlib.util.spec_from_file_location("_shared_tls_helpers", Path(__file__).with_name("minio-tls.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def certificates(directory):
    """Generate separate localhost TLS and OIDC signing pairs using maintained cryptography."""
    tool = helpers()
    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SSI shared demo local CA")])
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca = (
        x509.CertificateBuilder()
        .subject_name(issuer)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        .sign(ca_key, hashes.SHA256())
    )
    tool.write_exclusive(directory / "ca.pem", ca.public_bytes(serialization.Encoding.PEM))
    tool.write_exclusive(
        directory / "ca.key",
        ca_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
    for name in ("tls", "oidc"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        common_name = "localhost" if name == "tls" else "SSI demo OIDC signing"
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        )
        if name == "tls":
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        cert = builder.sign(ca_key, hashes.SHA256())
        tool.write_exclusive(directory / f"{name}.pem", cert.public_bytes(serialization.Encoding.PEM))
        tool.write_exclusive(
            directory / f"{name}.key",
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ),
        )


def prepare(workspace, origin):
    """Preserve existing credentials; incomplete preparation requires explicit diagnosis, not replacement."""
    origin = checked_origin(origin)
    directory = Path(workspace).resolve() / "secrets/shared-demo"
    if directory.exists():
        state = json.loads((directory / "prepared.json").read_text())
        if state["origin"] != origin:
            raise ValueError("Existing demo origin differs; preserved without changes.")
        return directory
    tool = helpers()
    tool.protect_directory(directory)
    tool.protect_directory(directory / "tls")
    runtime_password, migration_password = secrets.token_hex(32), secrets.token_hex(32)
    backend = {
        "PUBLIC_ORIGIN": origin,
        "POSTGRES_PASSWORD": runtime_password,
        "JWT_SECRET_KEY": secrets.token_hex(32),
        "OIDC_CLIENT_ID": "ssi-shared-demo",
        "OIDC_CLIENT_SECRET": secrets.token_hex(32),
    }
    migration = {
        "POSTGRES_DB": "cloud_shared_demo",
        "POSTGRES_USER": "cloud_demo_migration",
        "POSTGRES_HOST": "demo-db",
        "POSTGRES_PORT": "5432",
        "POSTGRES_PASSWORD": migration_password,
        "JWT_SECRET_KEY": secrets.token_hex(32),
    }
    database = {
        "POSTGRES_DB": "cloud_shared_demo",
        "POSTGRES_USER": "cloud_demo_migration",
        "POSTGRES_PASSWORD": migration_password,
    }
    for name, values in (("backend.env", backend), ("migration.env", migration), ("database.env", database)):
        tool.write_exclusive(directory / name, "".join(f"{k}={v}\n" for k, v in values.items()).encode())
    tool.write_exclusive(directory / "compose.env", f"SHARED_DEMO_SECRETS_DIR={directory.as_posix()}\n".encode())
    tool.write_exclusive(
        directory / "account.json",
        json.dumps({"username": "ssi-demo-user", "password": secrets.token_urlsafe(24)}).encode(),
    )
    tool.write_exclusive(directory / "nginx.conf", nginx_config(origin).encode())
    certificates(directory / "tls")
    tool.write_exclusive(directory / "prepared.json", json.dumps({"origin": origin, "prepared": True}).encode())
    return directory
