"""Provision explicitly scoped local runtime identities. Never print credentials."""
import argparse
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
CLIENT = 'perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z'
BUCKET = 'cloud-ciphertext'
TABLES = {'users', 'files', 'file_access', 'shamir_fragments', 'auth_sessions'}
SECURE_TABLE_PRIVILEGES = {
    'encrypted_files': 'SELECT, INSERT, UPDATE',
    'encrypted_upload_operations': 'SELECT, INSERT, UPDATE',
    # The web runtime only records a deletion request; advancing states is for the separate worker role.
    'file_deletions': 'SELECT, INSERT',
    'key_versions': 'SELECT, INSERT',
    'oidc_states': 'SELECT, INSERT, UPDATE, DELETE',
    'registration_challenges': 'SELECT, INSERT, UPDATE, DELETE',
    # Anonymous login: issue and consume (consumed_at/claimed_by) invitations and challenges; never delete.
    'anonymous_invitations': 'SELECT, INSERT, UPDATE',
    'anonymous_login_challenges': 'SELECT, INSERT, UPDATE',
    'shared_files': 'SELECT, INSERT, UPDATE',
    'shared_recipients': 'SELECT, INSERT',
    'shared_open_requests': 'SELECT, INSERT, UPDATE',
    'shared_open_approvals': 'SELECT, INSERT',
    'shared_deletion_requests': 'SELECT, INSERT, UPDATE',
    'shared_deletion_approvals': 'SELECT, INSERT',
    'shared_file_deletions': 'SELECT, INSERT',
}


def run(args, data=None, allowed=False):
    # Binary pipes avoid Windows translating LF into CRLF inside credentials.
    """Use binary stdin for secrets, capture output and withhold sensitive command diagnostics."""
    result = subprocess.run(args, input=None if data is None else data.encode('utf-8'),
                            capture_output=True, cwd=ROOT)
    result.stdout = result.stdout.decode('utf-8', errors='replace')
    result.stderr = result.stderr.decode('utf-8', errors='replace')
    if result.returncode and not allowed:
        # Child diagnostics may contain credentials. Never replay them.
        raise RuntimeError('Command failed; diagnostics withheld to protect credentials: ' + args[0])
    return result


def read_environment(path):
    """Read explicit local operator/runtime settings without logging values."""
    values = {}
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip().strip('\"').strip("'")
    return values


def create_environment(path):
    """Create independent backend credentials exclusively, preserving any existing environment."""
    content = (
        '# Backend runtime only. Do not commit or use for Docker initialization.\n'
        'POSTGRES_DB=cloud_files\nPOSTGRES_HOST=localhost\nPOSTGRES_PORT=55432\n'
        'POSTGRES_USER=cloud_app\n'
        f'POSTGRES_PASSWORD={secrets.token_hex(32)}\n'
        'MINIO_ACCESS_KEY=cloud_app_storage\n'
        f'MINIO_SECRET_KEY={secrets.token_hex(32)}\n'
        'MINIO_BUCKET=cloud-ciphertext\nMINIO_ENDPOINT=http://localhost:9000\n'
    )
    with path.open('x', encoding='utf-8') as stream:
        stream.write(content)
    path.chmod(0o600)


def storage_policy():
    """Limit the S3 identity to the private ciphertext bucket and object operations."""
    return {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['s3:ListBucket'],
         'Resource': [f'arn:aws:s3:::{BUCKET}']},
        {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject', 's3:DeleteObject'],
         'Resource': [f'arn:aws:s3:::{BUCKET}/*']},
    ]}


def sql(statement, runtime=None, allowed=False):
    """Run controlled SQL with the selected administrator/runtime identity through stdin."""
    if runtime:
        script = 'read -r PGPASSWORD; export PGPASSWORD; exec psql -h 127.0.0.1 -U cloud_app -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At'
        data = runtime['POSTGRES_PASSWORD'] + '\n' + statement
    else:
        script = 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -At'
        data = statement
    return run(['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-c', script], data, allowed)


def mc(arguments, values, payload='', runtime=False, allowed=False, user_add=False):
    """Run the temporary internal S3 client with explicit credentials supplied through stdin."""
    if runtime:
        key, secret = values['MINIO_ACCESS_KEY'], values['MINIO_SECRET_KEY']
    else:
        key, secret = values['MINIO_ROOT_USER'], values['MINIO_ROOT_PASSWORD']
    # Explicit alias configuration avoids credential-URL parsing differences.
    script = ('read -r access_key; read -r secret_key; read -r runtime_secret; '
              'mc alias set local http://minio:9000 "$access_key" "$secret_key" --api S3v4 >/dev/null || exit 1; ')
    if user_add:
        script += 'exec mc --json admin user add local cloud_app_storage "$runtime_secret"'
    else:
        script += 'exec mc --json "$@"'
    # Secrets travel through stdin, not host command-line arguments.
    return run(['docker', 'run', '--rm', '-i', '--network', 'perdeu-se-na-cloud_storage',
                '--entrypoint', '/bin/sh', CLIENT, '-c', script, 'sh', *arguments],
               key + '\n' + secret + '\n' + values.get('MINIO_SECRET_KEY', '') + '\n' + payload, allowed)


def grant_sql(tables):
    """Generate minimum reviewed table/sequence grants from the application allowlist."""
    statements = []
    for table in sorted(TABLES.intersection(tables)):
        statements.append(f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.{table} TO cloud_app;')
    for table in sorted(set(SECURE_TABLE_PRIVILEGES).intersection(tables)):
        statements.append(f'REVOKE ALL PRIVILEGES ON TABLE public.{table} FROM cloud_app;')
        statements.append(f'GRANT {SECURE_TABLE_PRIVILEGES[table]} ON TABLE public.{table} TO cloud_app;')
    if 'audit_log' in tables:
        statements.append('REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.audit_log FROM cloud_app;')
        statements.append('GRANT SELECT, INSERT ON TABLE public.audit_log TO cloud_app;')
        statements.append("SELECT format('GRANT USAGE ON SEQUENCE %s TO cloud_app', pg_get_serial_sequence('public.audit_log','id')) WHERE pg_get_serial_sequence('public.audit_log','id') IS NOT NULL \\gexec")
    return '\n'.join(statements)


def provision(root, runtime):
    # Refuse to take over existing identities or policies.
    """Create restricted DB/S3 identities while refusing existing resources or replacements."""
    if sql("SELECT 1 FROM pg_roles WHERE rolname='cloud_app';").stdout.strip():
        raise RuntimeError('cloud_app already exists; no password or permissions changed. Use grants/verify explicitly.')
    users = mc(['admin', 'user', 'list', 'local'], root).stdout
    if 'cloud_app_storage' in users:
        raise RuntimeError('Storage identity already exists; refusing to replace it.')
    policies = mc(['admin', 'policy', 'list', 'local'], root).stdout
    if 'cloud-app-runtime' in policies:
        raise RuntimeError('Storage policy already exists; refusing to replace it.')
    buckets = mc(['ls', 'local'], root).stdout
    if BUCKET in buckets:
        raise RuntimeError('Target bucket already exists; review ownership before provisioning.')
    db = root['POSTGRES_DB']
    if not re.fullmatch(r'[a-z_][a-z0-9_]*', db):
        raise RuntimeError('Database name requires explicit identifier review.')
    password = runtime['POSTGRES_PASSWORD']
    if not re.fullmatch(r'[0-9a-f]{64}', password):
        raise RuntimeError('Expected locally generated hex password.')
    sql(f"""BEGIN;
CREATE ROLE cloud_app LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
REVOKE CONNECT, CREATE, TEMPORARY ON DATABASE {db} FROM PUBLIC;
GRANT CONNECT ON DATABASE {db} TO cloud_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cloud_app;
COMMIT;
""")
    apply_grants()
    mc(['mb', 'local/' + BUCKET], root)
    mc(['anonymous', 'set', 'none', 'local/' + BUCKET], root)
    mc(['admin', 'policy', 'create', 'local', 'cloud-app-runtime', '/dev/stdin'], root,
       json.dumps(storage_policy()))
    mc([], {**root, **runtime}, user_add=True)
    mc(['admin', 'policy', 'attach', 'local', 'cloud-app-runtime', '--user', 'cloud_app_storage'], root)
    print('PASS: runtime identities and private bucket provisioned; root credentials unchanged')


def apply_grants():
    """Apply the explicit table allowlist after the application migrations exist."""
    tables = sql("SELECT tablename FROM pg_tables WHERE schemaname='public';").stdout.splitlines()
    statement = grant_sql(tables)
    if statement:
        sql(statement)
    missing = sorted((TABLES | set(SECURE_TABLE_PRIVILEGES) | {'audit_log'}) - set(tables))
    if missing:
        print('PENDING: backend migrations/tables missing: ' + ', '.join(missing))
    print('PASS: only explicit existing application-table grants applied')


def verify(root, runtime):
    """Exercise allowed/denied synthetic SQL/S3 operations and remove its temporary probes."""
    assert sql('SELECT current_user;', runtime).stdout.strip() == 'cloud_app'
    for denied in ['CREATE TABLE public.ssi_denied_probe(id integer);',
                   'CREATE TEMP TABLE ssi_denied_probe(id integer);',
                   'CREATE ROLE ssi_denied_probe;', 'CREATE DATABASE ssi_denied_probe;']:
        assert sql(denied, runtime, allowed=True).returncode != 0, 'Forbidden SQL unexpectedly succeeded'
    # Synthetic tables exercise CRUD/append ACLs without fabricating application migrations.
    token = uuid.uuid4().hex
    normal, audit = 'acl_probe_' + token, 'audit_probe_' + token
    try:
        sql(f'CREATE TABLE public.{normal}(id integer); CREATE TABLE public.{audit}(id integer); '
            f'GRANT SELECT, INSERT, UPDATE, DELETE ON public.{normal} TO cloud_app; '
            f'GRANT SELECT, INSERT ON public.{audit} TO cloud_app;')
        sql(f'INSERT INTO public.{normal} VALUES(1); SELECT * FROM public.{normal}; '
            f'UPDATE public.{normal} SET id=2; DELETE FROM public.{normal}; '
            f'INSERT INTO public.{audit} VALUES(1); SELECT * FROM public.{audit};', runtime)
        for action in [f'UPDATE public.{audit} SET id=2;', f'DELETE FROM public.{audit};', f'DROP TABLE public.{normal};']:
            assert sql(action, runtime, allowed=True).returncode != 0
    finally:
        sql(f'DROP TABLE IF EXISTS public.{normal}; DROP TABLE IF EXISTS public.{audit};')
    print('PASS: real password login, synthetic CRUD/append, denied audit mutation/DDL/role/database creation')
    object_name = 'acl-probe-' + token
    other = 'acl-denied-' + token
    try:
        mc(['pipe', 'local/' + BUCKET + '/' + object_name], runtime, 'synthetic-access-evidence', runtime=True)
        assert mc(['cat', 'local/' + BUCKET + '/' + object_name], runtime, runtime=True).stdout.strip() == 'synthetic-access-evidence'
        mc(['ls', 'local/' + BUCKET], runtime, runtime=True)
        mc(['mb', 'local/' + other], root)
        for arguments in [['ls', 'local/' + other],
                          ['anonymous', 'set', 'download', 'local/' + BUCKET],
                          ['admin', 'user', 'list', 'local']]:
            result = mc(arguments, runtime, runtime=True, allowed=True)
            assert result.returncode != 0 and 'AccessDenied' in result.stdout + result.stderr, 'Expected access-denied response'
        # mc rb can refuse locally when a bucket is nonempty, without testing IAM.
        # Send DeleteBucket directly and require the server's authorization denial.
        script = ('read -r access_key; read -r secret_key; exec curl -s -o /dev/null -w "%{http_code}" '
                  '--aws-sigv4 "aws:amz:us-east-1:s3" --user "$access_key:$secret_key" '
                  '--request DELETE http://127.0.0.1:9000/cloud-ciphertext')
        denied = run(['docker', 'compose', 'exec', '-T', 'minio', 'sh', '-c', script],
                     runtime['MINIO_ACCESS_KEY'] + '\n' + runtime['MINIO_SECRET_KEY'] + '\n')
        assert denied.stdout == '403', 'DeleteBucket was not denied by the S3 server'
        # Anonymous HTTP must not reveal the synthetic object.
        response = run(['docker', 'compose', 'exec', '-T', 'minio', 'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}',
                        'http://127.0.0.1:9000/' + BUCKET + '/' + object_name])
        assert response.stdout == '403'
        mc(['rm', 'local/' + BUCKET + '/' + object_name], runtime, runtime=True)
    finally:
        mc(['rm', 'local/' + BUCKET + '/' + object_name], root, allowed=True)
        mc(['rb', 'local/' + other], root, allowed=True)
    print('PASS: S3 put/get/list/delete; anonymous, cross-bucket, bucket deletion, policy and IAM access denied')
    print('LIMITATION: actual backend tables require migrations and integration tests; other PostgreSQL databases retain their existing PUBLIC connection grants.')


def main():
    """Refuse active TLS before dispatching this legacy HTTP-only operator workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['provision', 'grants', 'verify'])
    action = parser.parse_args().action
    from storage_mode import require_http_development
    require_http_development()
    root = read_environment(ROOT / '.env')
    target = ROOT / '.env.backend'
    if not target.exists():
        if action != 'provision':
            raise RuntimeError('Provision runtime credentials first.')
        create_environment(target)
        # Match actual local endpoints without modifying infrastructure .env.
        text = target.read_text().replace('POSTGRES_DB=cloud_files', 'POSTGRES_DB=' + root['POSTGRES_DB'])
        text = text.replace('POSTGRES_PORT=55432', 'POSTGRES_PORT=' + root.get('POSTGRES_PORT', '55432'))
        text = text.replace('http://localhost:9000', 'http://localhost:' + root.get('MINIO_API_PORT', '9000'))
        target.write_text(text, encoding='utf-8')
    runtime = read_environment(target)
    if action == 'provision':
        provision(root, runtime)
    elif action == 'grants':
        apply_grants()
    else:
        verify(root, runtime)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Never emit raw subprocess output or credential-bearing exceptions.
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__), file=sys.stderr)
        sys.exit(1)
