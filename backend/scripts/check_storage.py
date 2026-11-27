"""Opt-in synthetic MinIO test; run from backend with runtime credentials provisioned."""
import argparse
import os
from pathlib import Path
import sys
from uuid import uuid4

# Running a script directly puts scripts/, rather than backend/, on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.storage import create_storage, StorageConflict, StoredObjectMissing


def main():
    """Exercise restricted synthetic S3 round trips/conflicts and remove only its new object."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path,
                        default=Path(__file__).resolve().parents[2] / '.env.backend')
    args = parser.parse_args()
    # This explicit test loader does not change the application's Settings class.
    values = {}
    for line in args.env_file.read_text(encoding='utf-8-sig').splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip()
    storage = create_storage(endpoint=values['MINIO_ENDPOINT'],
                             access_key=values['MINIO_ACCESS_KEY'],
                             secret_key=values['MINIO_SECRET_KEY'],
                             bucket=values['MINIO_BUCKET'],
                             ca_bundle=values.get('MINIO_CA_BUNDLE'))
    identifier = uuid4()
    payload = os.urandom(64)  # Synthetic bytes, not a browser encryption test.
    created = False
    try:
        storage.put(identifier, payload)
        created = True
        assert storage.get(identifier) == payload
        try:
            storage.put(identifier, os.urandom(64))
        except StorageConflict:
            pass
        else:
            raise AssertionError('An existing object was overwritten.')
        assert storage.get(identifier) == payload
        storage.delete(identifier)
        storage.delete(identifier)  # S3 deletion must be idempotent.
        try:
            storage.get(identifier)
        except StoredObjectMissing:
            pass
        else:
            raise AssertionError('Deleted object remained accessible.')
    finally:
        if created:
            storage.delete(identifier)
    print('PASS: restricted-credential put/get, exact bytes, duplicate-write rejection, delete and missing object')
    print('Synthetic object removed. No API, encryption, KMS or authorization result is claimed.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: storage integration (' + type(error).__name__ + '); credentials and diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
