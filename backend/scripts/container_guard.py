"""Container prerequisites only; no replacement Settings, app, DB or migrations."""
import argparse
import importlib
import json
import os
from pathlib import Path
import re
import ssl
import sys

REQUIRED_SOURCE = (
    'requirements.txt', 'requirements-storage.txt', 'app/__init__.py', 'app/main.py',
    'app/config.py', 'app/db.py', 'app/models.py', 'app/auth/session_dependencies.py',
    'app/files/router.py', 'app/files/interfaces.py', 'app/files/schemas.py',
    'app/files/permissions.py', 'app/storage.py', 'app/kms.py', 'app/kms_workloads.py',
)
SECRET_FIELDS = {'POSTGRES_DB', 'POSTGRES_USER', 'POSTGRES_PASSWORD', 'JWT_SECRET_KEY',
                 'MINIO_ACCESS_KEY', 'MINIO_SECRET_KEY'}
OPTIONAL_FIELDS = {'OIDC_ENABLED', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET',
                   'FILE_SERVICE_ENABLED', 'UPLOAD_LEASE_SECONDS', 'UPLOAD_MAX_PENDING',
                   'UPLOAD_MAX_ACTIVE', 'ALLOW_PASSWORD_PROTOTYPE'}
# Local backend profile and the isolated HTTPS file demo (deploy/file-demo.yaml); nothing public.
# The project's reserved ngrok domain is the only public origin (file demo 'public' mode, infra/AUTHENTIK.md).
ALLOWED_ORIGINS = frozenset({'http://localhost:8000', 'https://localhost:18443',
                             'https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev'})
FIXED_FIELDS = {
    'POSTGRES_HOST': 'postgres', 'POSTGRES_PORT': '5432',
    'MINIO_ENDPOINT': 'https://minio:9000', 'MINIO_BUCKET': 'cloud-ciphertext',
    'KMS_ENDPOINT': 'https://openbao:8200',
}


class PrerequisiteError(Exception):
    """Details stay internal; the CLI never prints credential-bearing errors."""


def validate_source(root):
    """Refuse incomplete shared source before building or starting the backend."""
    if any(not (root / name).is_file() for name in REQUIRED_SOURCE):
        raise PrerequisiteError('Reviewed combined backend source is incomplete.')


def read_bounded(path):
    """Read a small runtime input without allowing unbounded configuration files."""
    try:
        with Path(path).open('rb') as stream:
            data = stream.read(16385)
        if len(data) > 16384:
            raise PrerequisiteError('Runtime input exceeds its bound.')
        return data.decode('utf-8-sig')
    except (OSError, UnicodeError, TypeError):
        raise PrerequisiteError('Required runtime input is unavailable.') from None


def credential(value):
    """Accept bounded printable non-placeholder credentials without interpreting shell syntax."""
    return (isinstance(value, str) and 0 < len(value) <= 8192 and value.isascii()
            and all(32 < ord(char) < 127 for char in value)
            and not value.startswith(('CHANGE_ME', 'YOUR_', '<')))


def read_runtime(path):
    """Load required credentials and explicit optional controls; reject duplicates, unknowns and omissions."""
    values = {}
    for line in read_bounded(path).splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or key not in SECRET_FIELDS | OPTIONAL_FIELDS or key in values or not credential(value):
            raise PrerequisiteError('Invalid runtime-file format.')
        values[key] = value
    if not SECRET_FIELDS <= set(values):
        raise PrerequisiteError('Runtime credentials are incomplete.')
    return values


def no_duplicate_keys(pairs):
    """Reject duplicate JSON keys in an AppRole profile."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise PrerequisiteError('Duplicate profile field.')
        result[key] = value
    return result


def validate_runtime(values):
    """Require restricted identities, fixed internal endpoints and valid public CA/runtime profile inputs."""
    if (any(values.get(key) != expected for key, expected in FIXED_FIELDS.items())
            or values.get('PUBLIC_ORIGIN') not in ALLOWED_ORIGINS):
        raise PrerequisiteError('Unexpected container endpoint or origin.')
    if values.get('ALLOW_PASSWORD_PROTOTYPE', 'false').casefold() != 'false':
        raise PrerequisiteError('Password prototype is forbidden in this runtime container.')
    if (values.get('POSTGRES_USER') != 'cloud_app'
            or values.get('MINIO_ACCESS_KEY') != 'cloud_app_storage'
            or not re.fullmatch(r'[a-z_][a-z0-9_]{0,62}', values.get('POSTGRES_DB', ''))
            or any(not credential(values.get(key)) for key in SECRET_FIELDS)
            or len(values['JWT_SECRET_KEY'].encode()) < 32):
        raise PrerequisiteError('Restricted runtime configuration is required.')
    for key in ('MINIO_CA_BUNDLE', 'KMS_CA_FILE'):
        try:
            path = Path(values[key])
            if not path.is_absolute() or not path.is_file():
                raise PrerequisiteError('Explicit public CA file required.')
            ssl.create_default_context(cafile=str(path))
        except (KeyError, TypeError, OSError, ssl.SSLError):
            raise PrerequisiteError('Required CA is unavailable or invalid.') from None
    try:
        profile = json.loads(read_bounded(values['KMS_RUNTIME_PROFILE']), object_pairs_hook=no_duplicate_keys)
    except (KeyError, json.JSONDecodeError):
        raise PrerequisiteError('Runtime AppRole profile is unavailable.') from None
    if (not isinstance(profile, dict)
            or set(profile) != {'role_id', 'secret_id', 'secret_id_accessor', 'policy', 'max_ttl'}
            or profile.get('policy') != 'cloud-kms-runtime'
            or type(profile.get('max_ttl')) is not int or not 0 < profile['max_ttl'] <= 3600
            or any(not credential(profile.get(key)) for key in ('role_id', 'secret_id', 'secret_id_accessor'))):
        raise PrerequisiteError('A runtime-only AppRole profile is required.')


def validate_settings(settings, values):
    """Require the existing Settings instance to consume exactly the reviewed runtime values."""
    fields = SECRET_FIELDS | set(FIXED_FIELDS) | {'PUBLIC_ORIGIN', 'MINIO_CA_BUNDLE', 'KMS_CA_FILE',
                                                  'KMS_RUNTIME_PROFILE'}
    fields |= OPTIONAL_FIELDS & set(values)
    for key in fields:
        actual = getattr(settings, key.lower(), None)
        if hasattr(actual, 'get_secret_value'):
            actual = actual.get_secret_value()
        matches = str(actual) == values.get(key)
        if isinstance(actual, bool):
            matches = str(actual).lower() == values.get(key, '').lower()
        if actual is None or not matches:
            raise PrerequisiteError('Existing Settings integration is incomplete.')


def main():
    """Check build/start prerequisites, load restricted settings and replace the process with Uvicorn."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-only', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    validate_source(root)
    if args.source_only:
        print('PASS: required combined source files present; integration is not implied.')
        return
    runtime = read_runtime(Path('/run/secrets/backend.env'))
    values = dict(os.environ) | runtime
    validate_runtime(values)
    os.environ.update(runtime)
    sys.path.insert(0, str(root))
    validate_settings(importlib.import_module('app.config').settings, values)
    os.chdir(root)
    os.execv(sys.executable, [sys.executable, '-m', 'uvicorn', 'app.main:app',
             '--host', '0.0.0.0', '--port', '8000', '--workers', '1',
             '--proxy-headers', '--forwarded-allow-ips', '127.0.0.1', '--limit-concurrency', '16', '--no-access-log'])  # Trust only the co-located nginx for the client IP; 4 refused two concurrent logins (503).


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('BLOCKED: backend prerequisites or shared Settings integration incomplete; sensitive diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
