"""Scheduled checkpoint publisher / independently retained monitor. Credentials must be explicitly scoped."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from app.audit_checkpoints import (
    CheckpointUnavailable,
    ObjectLockCheckpointStore,
    SupabaseCheckpointStore,
)
from app.checkpoint_jobs import CheckpointMonitor, CheckpointPublisher, CheckpointState, DualCheckpointStore
from app.models import AuditLog
from app.storage import create_s3_client


def required(name):
    value = os.environ.get(name)
    if not value:
        raise ValueError(f'Missing {name}.')
    return value


def token_provider(variable):
    path = Path(required(variable))
    if not path.is_absolute():
        raise ValueError(f'{variable} must be an absolute path.')

    def read_token():
        try:
            return path.read_text(encoding='utf-8').strip()
        except OSError:
            raise CheckpointUnavailable('Supabase checkpoint credential is unavailable.') from None

    return read_token


def create_checkpoint_store(mode):
    endpoint = required('AUDIT_MINIO_ENDPOINT')
    bucket = required('AUDIT_MINIO_BUCKET')
    ca_file = required('AUDIT_MINIO_CA_FILE')
    read_access_key = required(
        'AUDIT_MINIO_READ_ACCESS_KEY' if mode == 'monitor' else 'AUDIT_MINIO_CONFIRM_READ_ACCESS_KEY'
    )
    read_secret_key = required(
        'AUDIT_MINIO_READ_SECRET_KEY' if mode == 'monitor' else 'AUDIT_MINIO_CONFIRM_READ_SECRET_KEY'
    )
    reader_client = create_s3_client(
        endpoint=endpoint,
        access_key=read_access_key,
        secret_key=read_secret_key,
        ca_bundle=ca_file,
    )
    minio_reader = ObjectLockCheckpointStore(client=reader_client, bucket=bucket, retention_days=1)

    supabase_options = {
        'project_url': required('AUDIT_SUPABASE_URL'),
        'bucket': required('AUDIT_SUPABASE_BUCKET'),
        'publishable_key': required('AUDIT_SUPABASE_PUBLISHABLE_KEY'),
    }
    token_file_variable = (
        'AUDIT_SUPABASE_VERIFIER_TOKEN_FILE'
        if mode == 'monitor' else 'AUDIT_SUPABASE_CONFIRM_TOKEN_FILE'
    )
    supabase_reader = SupabaseCheckpointStore(
        **supabase_options,
        key_provider=token_provider(token_file_variable),
    )
    readers = (supabase_reader, minio_reader)
    if mode == 'monitor':
        return DualCheckpointStore(writers=(), readers=readers)

    writer_client = create_s3_client(
        endpoint=endpoint,
        access_key=required('AUDIT_MINIO_WRITE_ACCESS_KEY'),
        secret_key=required('AUDIT_MINIO_WRITE_SECRET_KEY'),
        ca_bundle=ca_file,
    )
    minio_writer = ObjectLockCheckpointStore(client=writer_client, bucket=bucket, retention_days=1)
    supabase_writer = SupabaseCheckpointStore(
        **supabase_options,
        key_provider=token_provider('AUDIT_SUPABASE_UPLOADER_TOKEN_FILE'),
    )
    return DualCheckpointStore(writers=(supabase_writer, minio_writer), readers=readers)


def health_file():
    return Path(required('AUDIT_JOB_STATE')).with_name('health.json')


def write_health(status):
    path = health_file()
    temporary = path.with_suffix('.tmp')
    with temporary.open('w', encoding='utf-8') as stream:
        json.dump(status, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def previous_ok():
    try:
        return json.loads(health_file().read_text()).get('ok')
    except (OSError, ValueError, AttributeError):
        return None


def send_alert(status, previous):
    """Notify a human channel when the health state changes; never raise, never send credentials."""
    variable = os.environ.get('AUDIT_ALERT_WEBHOOK_FILE')
    if not variable or status['ok'] == previous:
        return None
    try:
        url = Path(variable).read_text(encoding='utf-8').strip()
        if not url.startswith('https://'):
            return 'invalid-webhook'
        text = (f"[SSI audit {status['mode']}] RECOVERED at {status['checked_at']}" if status['ok'] else
                f"[SSI audit {status['mode']}] ALERT at {status['checked_at']}: {status.get('problem', 'unknown')}")
        request = urllib.request.Request(url, data=json.dumps({'content': text[:1900]}).encode(),
                                         headers={'Content-Type': 'application/json',
                                                  'User-Agent': 'ssi-audit-monitor'}, method='POST')
        with urllib.request.urlopen(request, timeout=10) as response:
            return 'sent' if response.status in (200, 204) else f'http-{response.status}'
    except Exception as error:  # alert delivery must not stop monitoring; expose only the class
        return type(error).__name__


def healthcheck(now=None):
    try:
        status = json.loads(health_file().read_text())
        checked = datetime.fromisoformat(status['checked_at'])
        age = ((now or datetime.now(timezone.utc)) - checked).total_seconds()
        return status.get('ok') is True and 0 <= age < 90
    except (OSError, ValueError, KeyError, TypeError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['publisher', 'monitor'])
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--healthcheck', action='store_true')
    args = parser.parse_args(argv)
    if args.healthcheck:
        return 0 if healthcheck() else 1
    state = CheckpointState(required('AUDIT_JOB_STATE'))
    store = create_checkpoint_store(args.mode)
    chain_id = required('AUDIT_CHAIN_ID')
    if args.mode == 'publisher':
        key = serialization.load_pem_private_key(Path(required('AUDIT_SIGNING_KEY_FILE')).read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != 'secp256r1':
            raise ValueError('A dedicated P-256 checkpoint signing key is required.')
        job = CheckpointPublisher(state, store, key, chain_id)
    else:
        key = serialization.load_pem_public_key(Path(required('AUDIT_PUBLIC_KEY_FILE')).read_bytes())
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != 'secp256r1':
            raise ValueError('An independently trusted P-256 public key is required.')
        job = CheckpointMonitor(state, store, key, chain_id)
    engine = create_engine(required('AUDIT_DATABASE_URL'), pool_pre_ping=True)
    while True:
        try:
            with Session(engine) as db:
                db.execute(text('SET TRANSACTION READ ONLY'))
                rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id)))
            if args.mode == 'publisher':
                status = job.step(rows)
            else:
                source = CheckpointState(required('AUDIT_PUBLISHER_STATE'), read_only=True).load()
                status = job.check(source, rows)
        except CheckpointUnavailable as error:
            status = {'ok': False, 'problem': str(error)}
        except Exception as error:
            # Dependency exceptions can embed credentials and endpoints; expose only the class.
            status = {'ok': False, 'problem': type(error).__name__}
        status.update(mode=args.mode, checked_at=datetime.now(timezone.utc).isoformat())
        delivery = send_alert(status, previous_ok())
        if delivery:
            status['alert_delivery'] = delivery
        write_health(status)
        print(json.dumps(status), flush=True)
        if args.once:
            return 0 if status['ok'] else 1
        time.sleep(30)


if __name__ == '__main__':
    raise SystemExit(main())
