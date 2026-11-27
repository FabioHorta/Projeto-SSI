"""Prepare local MinIO TLS; never overwrite secrets or change Docker services."""
import argparse
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import os
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'secrets/minio'


def protect_directory(path):
    """Restrict the local operator directory using Windows ACLs or Unix owner permissions."""
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if os.name == 'nt':
        identity = subprocess.check_output(['whoami'], text=True).strip()
        result = subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r',
                                 identity + ':(OI)(CI)F'], capture_output=True)
        if result.returncode:
            raise RuntimeError('Cannot restrict local TLS directory ACLs.')
    else:
        path.chmod(0o700)


def write_exclusive(path, content):
    """Persist new protected material without replacing an existing file."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def create_tls(target):
    # Exclusive directory creation also prevents concurrent initializers.
    """Generate an independent local CA/server pair with the approved identities and algorithms."""
    target.mkdir(mode=0o700, parents=False, exist_ok=False)
    protect_directory(target)
    operator, server = target / 'operator', target / 'tls'
    operator.mkdir(mode=0o700)
    server.mkdir(mode=0o700)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Project local MinIO CA')])
    ca = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    certificate = (x509.CertificateBuilder()
          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'minio')]))
          .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName('minio'), x509.DNSName('localhost'),
                                                     x509.IPAddress(ip_address('127.0.0.1'))]), critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
          .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    for destination, private in [(operator / 'ca.key', ca_key), (server / 'private.key', key)]:
        write_exclusive(destination, private.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write_exclusive(server / 'public.crt', certificate.public_bytes(serialization.Encoding.PEM))
    write_exclusive(server / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM))
    # The server is non-root; on Unix allow only its fixed group to read its key.
    # Windows Docker bind-mount readability is verified before activation.
    if os.name != 'nt':
        if os.geteuid() == 0:
            os.chown(server, -1, 10001)
            os.chown(server / 'private.key', -1, 10001)
        server.chmod(0o750)
        (server / 'private.key').chmod(0o640)
        for item in ('public.crt', 'ca.pem'):
            (server / item).chmod(0o644)


def create_runtime_environment(source, target, ca, port):
    """Create a separate restricted HTTPS environment while preserving the host source file."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid local MinIO port.')
    ca = ca.resolve(strict=True)
    original = source.read_text(encoding='utf-8-sig')
    lines = [line for line in original.splitlines()
             if not line.startswith(('MINIO_ENDPOINT=', 'MINIO_CA_BUNDLE='))]
    lines += [f'MINIO_ENDPOINT=https://localhost:{port}', 'MINIO_CA_BUNDLE=' + ca.as_posix()]
    protect_directory(target.parent)
    write_exclusive(target, ('\n'.join(lines) + '\n').encode())


def read_port():
    """Read the configured local MinIO API port without displaying other environment values."""
    for line in (ROOT / '.env').read_text(encoding='utf-8-sig').splitlines():
        if line.startswith('MINIO_API_PORT='):
            return int(line.split('=', 1)[1].strip())
    return 9000


def main():
    """Prepare new TLS material or runtime settings; never activate or overwrite them."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'runtime-env'])
    args = parser.parse_args()
    if args.action == 'prepare':
        TARGET.parent.mkdir(mode=0o700, exist_ok=True)
        create_tls(TARGET)
        print('PASS: separate MinIO CA/server certificates created; existing files never overwritten.')
    else:
        create_runtime_environment(ROOT / '.env.backend', TARGET / 'runtime/.env.backend.tls',
                                   TARGET / 'tls/ca.pem', read_port())
        print('PASS: separate protected host TLS runtime environment created; source unchanged.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: MinIO TLS preparation (' + type(error).__name__ + '); sensitive diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
