"""KE provisioning and cryptographic deletion workers against a disposable PostgreSQL *_test database."""

import os
from datetime import datetime, timedelta, timezone
import hashlib
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from app.auth.key_models import RegisteredKey
from app.auth.key_registry import encode64
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.files.deletion import DeletionWorker
from app.files.permissions import ResourceNotAccessible
from app.files.persistence_models import EncryptedFile, FileDeletion, UploadOperation
from app.files.provisioner import KeyProvisioningWorker
from app.files.repository import SqlUploadRepository
from app.files.upload_ports import UploadDependencyUnavailable, UploadIdentity
from app.kms import KmsUnavailable
from app.models import AuthType, Base, User
from app.storage import StoredObjectMissing


class FakeTransitKeys:
    def __init__(self):
        self.keys, self.fail = set(), False

    def ensure_key(self, file_id):
        if self.fail:
            raise KmsUnavailable()
        self.keys.add(file_id)

    def destroy(self, file_id):
        if self.fail:
            raise KmsUnavailable()
        self.keys.discard(file_id)


class FakeStorage:
    def __init__(self):
        self.objects, self.ignore_delete = {}, False

    def get(self, file_id):
        if file_id not in self.objects:
            raise StoredObjectMissing()
        return self.objects[file_id]

    def delete(self, file_id):
        if not self.ignore_delete:
            self.objects.pop(file_id, None)


@pytest.fixture
def env():
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("Explicit disposable PostgreSQL TEST_DATABASE_URL required.")
    url = make_url(value)
    assert url.get_backend_name() == "postgresql" and url.database.endswith("_test")
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(engine, expire_on_commit=False)
    # Workers claim the oldest work in the whole database, so start from an empty queue.
    with sessions.begin() as db:
        db.execute(text("TRUNCATE file_deletions, encrypted_upload_operations, encrypted_files"))
    events = []
    repo = SqlUploadRepository(sessions, lease_seconds=60, max_pending=5, max_active=20,
                               audit_writer=lambda db, **event: events.append(event["action"]))
    owner = uuid4()
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="lc_" + owner.hex))
    yield repo, sessions, owner, events
    engine.dispose()


def active_file(sessions, owner, storage=None, keys=None):
    file_id = uuid4()
    with sessions.begin() as db:
        db.add(EncryptedFile(id=file_id, owner_id=owner, status="ACTIVE", object_key="k" + file_id.hex,
                             canonical_manifest=b"{}", canonical_metadata=b"{}", signature=b"s",
                             protected_envelope="vault:v3:YQ==", activated_at=datetime.now(timezone.utc)))
    if storage is not None:
        storage.objects[file_id] = b"x" * 32
    if keys is not None:
        keys.keys.add(file_id)
    return file_id


def expire_deletion_lease(sessions, file_id):
    with sessions.begin() as db:
        db.execute(update(FileDeletion)
                   .where(FileDeletion.file_id == file_id, FileDeletion.lease_token.is_not(None))
                   .values(lease_expires_at=FileDeletion.requested_at))


# ---- KE provisioning ---------------------------------------------------------------------------

def test_provisioner_prepares_key_for_pending_upload_and_never_activates(env):
    repo, sessions, owner, _ = env
    identity = UploadIdentity(owner, uuid4(), uuid4(), "a" * 64)
    repo.reserve(identity)
    keys = FakeTransitKeys()
    assert KeyProvisioningWorker(repository=repo, provisioner=keys).run_once() is True
    assert identity.file_id in keys.keys
    record = repo.lookup(owner, identity.operation_id)
    assert record.status == "pending" and repo.get_file(owner, identity.file_id) is None
    assert repo.acquire(identity) is not None, "the provisioner must release its own lease"


def test_provisioner_failure_keeps_lease_so_retry_is_spaced(env):
    repo, _, owner, _ = env
    identity = UploadIdentity(owner, uuid4(), uuid4(), "b" * 64)
    repo.reserve(identity)
    keys = FakeTransitKeys()
    keys.fail = True
    worker = KeyProvisioningWorker(repository=repo, provisioner=keys)
    assert worker.run_once() is False
    assert repo.claim_for_provisioning() is None


def test_provisioner_ignores_tombstoned_failed_and_inactive_owner_files(env):
    repo, sessions, owner, _ = env
    ids = [UploadIdentity(owner, uuid4(), uuid4(), c * 64) for c in "cde"]
    for identity in ids:
        repo.reserve(identity)
    with sessions.begin() as db:
        db.execute(update(EncryptedFile).where(EncryptedFile.id == ids[0].file_id)
                   .values(status="TOMBSTONED", tombstoned_at=EncryptedFile.created_at))
        db.execute(update(UploadOperation).where(UploadOperation.file_id == ids[1].file_id)
                   .values(status="failed"))
        db.execute(update(EncryptedFile).where(EncryptedFile.id == ids[1].file_id).values(status="FAILED"))
        db.execute(update(UploadOperation).where(UploadOperation.file_id == ids[2].file_id)
                   .values(protected_envelope="vault:v1:YQ=="))
    assert repo.claim_for_provisioning() is None


# ---- Deletion ----------------------------------------------------------------------------------


def signed_delete(repo, sessions, owner, file_id):
    """Use a genuine registered ECDSA proof and the real repository worker path."""
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_numbers()
    jwk = dict(kty="EC", crv="P-256", x=encode64(public.x.to_bytes(32, 'big')),
               y=encode64(public.y.to_bytes(32, 'big')))
    key_id, now = uuid4(), datetime.now(timezone.utc)
    with sessions.begin() as db:
        file = db.get(EncryptedFile, file_id)
        digest = hashlib.sha256(file.canonical_manifest).hexdigest()
        db.add(RegisteredKey(id=key_id, owner_id=owner, purpose='ecdsa-signing', public_jwk=jwk,
                            fingerprint=hashlib.sha256(rfc8785.dumps(jwk)).hexdigest(),
                            status='active', created_at=now))
    payload = dict(domain='ssi-delete-request-v1', action='delete', request_id=str(uuid4()),
                   owner_id=str(owner), file_id=str(file_id), signing_key_id=str(key_id), revision=1,
                   file_manifest_sha256=digest, nonce='A' * 43,
                   expires_at=(now + timedelta(minutes=4)).isoformat())
    canonical = rfc8785.dumps(payload)
    r, s = utils.decode_dss_signature(key.sign(canonical, ec.ECDSA(hashes.SHA256())))
    return repo.request_owner_deletion(owner, file_id, canonical_authorization=canonical,
                                      authorization_signature=r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))

def test_owner_deletion_runs_to_deleted_with_confirmed_steps_and_audit(env):
    repo, sessions, owner, events = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    assert signed_delete(repo, sessions, owner, file_id) == "KE_DESTRUCTION_PENDING"
    assert repo.get_file(owner, file_id) is None, "access is blocked in the same transaction as the intent"
    assert repo.request_owner_deletion(owner, file_id) == "KE_DESTRUCTION_PENDING", "idempotent"
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    assert worker.run_once() == "CLEANUP_PENDING" and file_id not in keys.keys
    assert file_id in storage.objects, "ciphertext is cleaned only after the KE is gone"
    assert worker.run_once() == "DELETED" and file_id not in storage.objects
    assert worker.run_once() is None
    with sessions() as db:
        row, file = db.get(FileDeletion, file_id), db.get(EncryptedFile, file_id)
        assert row.key_version == 3 and row.completed_at is not None
        assert file.status == "TOMBSTONED" and file.protected_envelope is None and file.signature is None
    assert events == ["file.delete.intent", "file.delete.ke_destroyed", "file.delete.completed"]


def test_unconfirmed_ke_destruction_keeps_file_blocked_and_storage_untouched(env):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    signed_delete(repo, sessions, owner, file_id)
    keys.fail = True
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    assert worker.run_once() is None
    assert repo.deletion_state(owner, file_id) == "KE_DESTRUCTION_PENDING" and file_id in storage.objects
    assert repo.claim_deletion() is None, "retry waits for the lease to expire"
    keys.fail = False
    expire_deletion_lease(sessions, file_id)
    assert worker.run_once() == "CLEANUP_PENDING"


def test_unconfirmed_cleanup_stays_cleanup_pending(env):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    signed_delete(repo, sessions, owner, file_id)
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    worker.run_once()
    storage.ignore_delete = True
    expire_deletion_lease(sessions, file_id)
    assert worker.run_once() is None
    assert repo.deletion_state(owner, file_id) == "CLEANUP_PENDING"


def test_only_the_owner_of_an_active_owner_only_file_can_request_deletion(env):
    repo, sessions, owner, _ = env
    file_id = active_file(sessions, owner)
    with pytest.raises(ResourceNotAccessible):
        repo.request_owner_deletion(uuid4(), file_id)
    with pytest.raises(ResourceNotAccessible):
        repo.request_owner_deletion(owner, uuid4())
    repo.request_owner_deletion(owner, file_id)
    with pytest.raises(ResourceNotAccessible):
        repo.request_owner_deletion(uuid4(), file_id)
    assert repo.deletion_state(uuid4(), file_id) is None


def test_stale_deletion_lease_cannot_advance(env):
    repo, sessions, owner, _ = env
    file_id = active_file(sessions, owner)
    repo.request_owner_deletion(owner, file_id)
    stale = repo.claim_deletion()
    expire_deletion_lease(sessions, file_id)
    assert repo.claim_deletion() is not None
    with pytest.raises(UploadDependencyUnavailable):
        repo.advance_deletion(stale)


def test_audit_failure_on_request_leaves_file_active_and_no_deletion_row(env):
    repo, sessions, owner, _ = env
    file_id = active_file(sessions, owner)

    def broken(db, **event):
        raise RuntimeError("synthetic audit outage")

    repo.audit_writer = broken
    with pytest.raises(UploadDependencyUnavailable):
        repo.request_owner_deletion(owner, file_id)
    assert repo.get_file(owner, file_id) is not None
    assert repo.deletion_state(owner, file_id) is None


# ---- Deletion safety: provisioning race and KE re-confirmation --------------------------------

def recent_operation(sessions, owner, file_id):
    """A completed upload whose last activity was just now, as after a late browser retry."""
    with sessions.begin() as db:
        db.add(UploadOperation(owner_id=owner, operation_id=uuid4(), file_id=file_id, revision=1,
                               fingerprint="f" * 64, status="completed", completed_at=datetime.now(timezone.utc)))


def test_ke_is_not_destroyed_while_a_provisioning_call_could_still_land(env):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    recent_operation(sessions, owner, file_id)
    signed_delete(repo, sessions, owner, file_id)
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    assert worker.run_once() is None and file_id in keys.keys, "deferred inside the grace window"
    with sessions.begin() as db:
        db.execute(update(UploadOperation).where(UploadOperation.file_id == file_id)
                   .values(updated_at=text("now() - interval '5 minutes'")))
    expire_deletion_lease(sessions, file_id)
    assert worker.run_once() == "CLEANUP_PENDING" and file_id not in keys.keys


def test_cleanup_destroys_a_key_that_reappeared_after_destruction(env):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    signed_delete(repo, sessions, owner, file_id)
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    assert worker.run_once() == "CLEANUP_PENDING"
    keys.keys.add(file_id)  # a delayed create landed after the first destruction
    assert worker.run_once() == "DELETED" and file_id not in keys.keys


def test_deletion_is_refused_when_authorisation_fails(env):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    repo.request_owner_deletion(owner, file_id)

    class Deny:
        def authorize(self, context):
            return False

    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage, authorizer=Deny())
    assert worker.run_once() is None and file_id in keys.keys and file_id in storage.objects


@pytest.mark.parametrize('tamper', ['missing', 'signature', 'manifest'])
def test_at21_worker_keeps_key_when_persisted_authorization_is_missing_or_changed(env, tamper):
    repo, sessions, owner, _ = env
    storage, keys = FakeStorage(), FakeTransitKeys()
    file_id = active_file(sessions, owner, storage, keys)
    if tamper == 'missing':
        repo.request_owner_deletion(owner, file_id)
    else:
        signed_delete(repo, sessions, owner, file_id)
        with sessions.begin() as db:
            if tamper == 'signature':
                db.get(FileDeletion, file_id).authorization_signature = b'x' * 64
            else:
                db.get(EncryptedFile, file_id).canonical_manifest = b'{"changed":true}'
    worker = DeletionWorker(repository=repo, destroyer=keys, storage=storage)
    assert worker.run_once() is None
    assert file_id in keys.keys and file_id in storage.objects
    assert repo.deletion_state(owner, file_id) == 'KE_DESTRUCTION_PENDING'
