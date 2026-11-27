"""Synthetic recovery test doubles only. Never import into application code."""
import base64
from dataclasses import replace
import hashlib
import json
import threading
from types import SimpleNamespace
from uuid import uuid4

from app.files.upload_ports import (CanonicalParts, UploadRecord, UploadLease,
    UploadDependencyUnavailable, UploadReservationConflict, UploadVerificationRejected)
from app.storage import StoredObjectMissing, StorageUnavailable, StorageConflict
from app.kms import KmsUnavailable
from app.files.schemas import OwnerOnlyUploadParts
from test_file_policies import valid_upload


def fixture_canonical(value):
    # Only the known ASCII/integer fixture; NOT a general JCS implementation.
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def parts():
    value = valid_upload()
    value['manifest']['content_sha256'] = hashlib.sha256(value['content']).hexdigest()
    value['manifest']['metadata_sha256'] = hashlib.sha256(fixture_canonical(value['encrypted_metadata'])).hexdigest()
    value['manifest']['wrapped_key_sha256'] = hashlib.sha256(base64.urlsafe_b64decode(value['wrapped_key'])).hexdigest()
    return OwnerOnlyUploadParts.model_validate(value)


class FakeCrypto:
    def __init__(self):
        self.calls = 0
        self.reject = False
        self.unavailable = False

    def canonicalize(self, parts):
        return CanonicalParts(fixture_canonical(parts.manifest.model_dump(mode='json')),
                              fixture_canonical(parts.encrypted_metadata.model_dump(mode='json')))

    def verify(self, owner, parts, canonical):
        self.calls += 1
        if self.unavailable:
            raise UploadDependencyUnavailable('synthetic trusted-key lookup failure')
        if self.reject:
            raise UploadVerificationRejected('synthetic signature rejection')


class FakeAudit:
    def __init__(self):
        self.events = set()
        self.unavailable = False


class FakeRepository:
    def __init__(self):
        self.rows, self.files, self.tokens = {}, {}, {}
        self.tombstones = set()
        self.audit = FakeAudit()
        self.lock = threading.RLock()
        self.checkpoint_unknown = False
        self.commit_unknown = False
        self.reserve_unknown = False
        self.completions = 0

    @staticmethod
    def key(identity):
        return identity.owner_id, identity.operation_id

    def lookup(self, owner, operation):
        with self.lock:
            return self.rows.get((owner, operation))

    def reserve(self, identity):
        with self.lock:
            key = self.key(identity)
            old = self.rows.get(key)
            if old is not None:
                if old.identity != identity:
                    raise UploadReservationConflict()
                return old
            if identity.file_id in self.files or identity.file_id in self.tombstones:
                raise UploadReservationConflict()
            self.files[identity.file_id] = key
            self.rows[key] = UploadRecord(identity)
            if self.reserve_unknown:
                self.reserve_unknown = False
                raise UploadDependencyUnavailable()
            return self.rows[key]

    def acquire(self, identity):
        with self.lock:
            key = self.key(identity)
            row = self.rows[key]
            if key in self.tokens or row.status != 'pending':
                return None
            token = self.tokens[key] = uuid4()
            return UploadLease(row, token)

    def check(self, lease):
        key = self.key(lease.record.identity)
        if self.tokens.get(key) != lease.token or self.rows[key].status != 'pending':
            raise UploadDependencyUnavailable('synthetic expired/stale fence')
        return key

    def checkpoint_envelope(self, lease, envelope):
        with self.lock:
            key = self.check(lease)
            self.rows[key] = replace(self.rows[key], envelope=envelope)
            if self.checkpoint_unknown:
                self.checkpoint_unknown = False
                raise UploadDependencyUnavailable()

    def complete(self, lease, artifacts):
        with self.lock:
            self.completions += 1
            key = self.check(lease)
            if self.audit.unavailable:
                raise UploadDependencyUnavailable('synthetic audit failure')
            row = self.rows[key]
            assert artifacts.envelope == row.envelope
            assert not hasattr(artifacts, 'wrapped_key')
            file = SimpleNamespace(id=row.file_id, owner_id=row.owner_id, revision=1,
                                   sharing_mode='owner_only', status='ACTIVE')
            # Simulates one transaction, not a real DB durability/concurrency proof.
            self.audit.events.add((key, 'upload.completed'))
            self.rows[key] = replace(row, status='completed', file=file)
            if self.commit_unknown:
                self.commit_unknown = False
                raise UploadDependencyUnavailable()
            return self.rows[key]

    def fail(self, lease):
        with self.lock:
            key = self.check(lease)
            if self.audit.unavailable:
                raise UploadDependencyUnavailable()
            self.audit.events.add((key, 'upload.failed'))
            self.rows[key] = replace(self.rows[key], status='failed', error_code='UPLOAD_FAILED')
            return self.rows[key]

    def release(self, lease):
        with self.lock:
            key = self.key(lease.record.identity)
            if self.tokens.get(key) == lease.token:
                del self.tokens[key]


class FakeWrapping:
    def __init__(self, repository):
        self.repo, self.calls = repository, 0
        self.unavailable = False
        self.hook = None

    def protect(self, lease, wrapper):
        self.repo.check(lease)
        self.calls += 1
        assert len(wrapper) == 384
        if self.unavailable:
            raise KmsUnavailable('synthetic KMS failure')
        if self.hook:
            self.hook()
        return 'vault:v1:' + base64.b64encode(b'synthetic-envelope').decode()


class FakeStorage:
    def __init__(self):
        self.data, self.puts = {}, 0
        self.unavailable = False
        self.put_lost = False
        self.put_race = False

    def get(self, file_id):
        if self.unavailable:
            raise StorageUnavailable()
        if file_id not in self.data:
            raise StoredObjectMissing()
        return self.data[file_id]

    def put(self, file_id, content):
        self.puts += 1
        if file_id in self.data:
            raise StorageConflict()
        self.data[file_id] = content
        if self.put_lost:
            self.put_lost = False
            raise StorageUnavailable('synthetic saved-but-response-lost')
        if self.put_race:
            self.put_race = False
            raise StorageConflict()
