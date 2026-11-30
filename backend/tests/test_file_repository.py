from datetime import datetime, timedelta, timezone
from dataclasses import replace
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, Table, Column, Integer, MetaData, insert, func
from sqlalchemy.orm import sessionmaker

from app.models import User, AuthType
from app.files.upload_ports import (
    UploadIdentity,
    UploadLease,
    ActivationArtifacts,
    UploadReservationConflict,
    UploadDependencyUnavailable,
)


@pytest.fixture
def setup_repo():
    from app.files.persistence_models import EncryptedFile, UploadOperation
    from app.files.repository import SqlUploadRepository

    engine = create_engine("sqlite://")
    User.__table__.create(engine)
    EncryptedFile.__table__.create(engine)
    UploadOperation.__table__.create(engine)
    from app.files.provisioning import CANDIDATE_VIEW_SQL

    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE VIEW cloud_provision_candidates AS " + CANDIDATE_VIEW_SQL)
    sessions = sessionmaker(engine, expire_on_commit=False)
    owner = uuid4()
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="test"))
    now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    events = []

    def audit(db, **kw):
        assert kw["commit"] is False
        events.append(kw)

    repo = SqlUploadRepository(
        sessions, lease_seconds=30, max_pending=2, max_active=2, audit_writer=audit, clock=lambda db: now[0]
    )
    identity = UploadIdentity(owner, uuid4(), uuid4(), "a" * 64)
    return repo, identity, sessions, now, events


def test_reserve_is_permanent_owner_scoped_and_idempotent(setup_repo):
    r, i, sessions, now, events = setup_repo
    assert r.reserve(i).status == "pending"
    assert r.reserve(i).identity == i
    from app.files.persistence_models import EncryptedFile
    from app.storage import object_key

    with sessions() as db:
        assert db.get(EncryptedFile, i.file_id).object_key == object_key(i.file_id)
    assert r.lookup(uuid4(), i.operation_id) is None
    assert r.get_file(uuid4(), i.file_id) is None
    for changed in (replace(i, fingerprint="b" * 64), replace(i, file_id=uuid4()), replace(i, operation_id=uuid4())):
        with pytest.raises(UploadReservationConflict):
            r.reserve(changed)


def test_leases_fence_expire_and_checkpoint_is_immutable(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    first = r.acquire(i)
    assert r.acquire(i) is None
    r.checkpoint_envelope(first, "vault:v1:YQ==")
    with pytest.raises(UploadReservationConflict):
        r.checkpoint_envelope(first, "vault:v1:Yg==")
    now[0] += timedelta(seconds=31)
    with pytest.raises(UploadDependencyUnavailable):
        r.assert_live(first)
    second = r.acquire(i)
    assert second.token != first.token
    r.release(first)
    r.assert_live(second)
    for action in (lambda: r.checkpoint_envelope(first, "vault:v1:YQ=="), lambda: r.fail(first)):
        with pytest.raises(UploadDependencyUnavailable):
            action()


def test_complete_is_atomic_audited_and_repeat_does_not_append(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    r.checkpoint_envelope(lease, "vault:v1:YQ==")
    artifacts = ActivationArtifacts(b"{}", b"{}", b"signature", "vault:v1:YQ==")
    result = r.complete(lease, artifacts)
    assert result.status == "completed"
    assert result.file.status == "ACTIVE"
    assert r.get_file(i.owner_id, i.file_id).canonical_manifest == b"{}"
    assert len(r.list_files(i.owner_id)) == 1
    with pytest.raises(UploadDependencyUnavailable):
        r.complete(lease, artifacts)
    assert len(events) == 1


def test_audit_failure_rolls_back_and_failure_is_quarantined(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    r.checkpoint_envelope(lease, "vault:v1:YQ==")
    writer = r.audit_writer

    def broken(*a, **kw):
        raise RuntimeError("sensitive backend details")

    r.audit_writer = broken
    with pytest.raises(UploadDependencyUnavailable) as error:
        r.complete(lease, ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ=="))
    assert "sensitive" not in str(error.value)
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"
    assert r.list_files(i.owner_id) == []
    r.audit_writer = writer
    assert r.fail(lease).error_code == "UPLOAD_FAILED"
    assert r.acquire(i) is None
    assert r.list_files(i.owner_id) == []


def test_tombstone_never_reactivated_or_reused(setup_repo):
    from app.files.persistence_models import EncryptedFile

    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    with sessions.begin() as db:
        file = db.get(EncryptedFile, i.file_id)
        file.status = "TOMBSTONED"
        file.tombstoned_at = now[0]
    with pytest.raises(UploadDependencyUnavailable):
        r.assert_live(lease)
    with pytest.raises(UploadReservationConflict):
        r.reserve(replace(i, operation_id=uuid4()))


def test_quota_reservation_limits_pending_and_future_active(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    r.reserve(replace(i, operation_id=uuid4(), file_id=uuid4()))
    with pytest.raises(UploadReservationConflict):
        r.reserve(replace(i, operation_id=uuid4(), file_id=uuid4()))


def test_forged_identity_and_expired_complete_cannot_progress(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    forged = UploadLease(replace(lease.record, identity=replace(i, owner_id=uuid4())), lease.token)
    with pytest.raises(UploadDependencyUnavailable):
        r.assert_live(forged)
    with pytest.raises(UploadReservationConflict):
        r.acquire(replace(i, fingerprint="b" * 64))
    r.checkpoint_envelope(lease, "vault:v1:YQ==")
    now[0] += timedelta(seconds=30)
    with pytest.raises(UploadDependencyUnavailable):
        r.complete(lease, ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ=="))
    assert events == []


def test_failure_audit_rollback_and_checkpoint_validation(setup_repo):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    with pytest.raises(UploadDependencyUnavailable):
        r.checkpoint_envelope(lease, "raw-rsa-wrapper")
    assert r.lookup(i.owner_id, i.operation_id).envelope is None

    def broken(*a, **kw):
        raise RuntimeError("private")

    r.audit_writer = broken
    with pytest.raises(UploadDependencyUnavailable):
        r.fail(lease)
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"
    r.assert_live(lease)


def test_default_clock_rejects_sqlite_runtime(setup_repo):
    from app.files.repository import SqlUploadRepository

    r, i, sessions, now, events = setup_repo
    runtime = SqlUploadRepository(sessions, lease_seconds=30, max_pending=2, max_active=2)
    with pytest.raises(UploadDependencyUnavailable):
        runtime.lookup(i.owner_id, i.operation_id)


def test_audit_sql_write_uses_activation_transaction(setup_repo):
    r, i, sessions, now, events = setup_repo
    audit_table = Table("test_atomic_audit", MetaData(), Column("id", Integer, primary_key=True))
    audit_table.create(sessions.kw["bind"])
    r.reserve(i)
    lease = r.acquire(i)
    r.checkpoint_envelope(lease, "vault:v1:YQ==")

    def broken(db, **kw):
        db.execute(insert(audit_table).values(id=1))
        raise RuntimeError("audit chain failed")

    r.audit_writer = broken
    with pytest.raises(UploadDependencyUnavailable):
        r.complete(lease, ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ=="))
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(audit_table)) == 0
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"

    def successful(db, **kw):
        db.execute(insert(audit_table).values(id=1))

    r.audit_writer = successful
    assert r.complete(lease, ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ==")).status == "completed"
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(audit_table)) == 1


@pytest.mark.parametrize("transition", ["complete", "fail"])
def test_audit_wait_cannot_commit_after_lease_expiry(setup_repo, transition):
    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    lease = r.acquire(i)
    r.checkpoint_envelope(lease, "vault:v1:YQ==")

    def slow_audit(db, **event):
        now[0] += timedelta(seconds=31)

    r.audit_writer = slow_audit
    with pytest.raises(UploadDependencyUnavailable):
        if transition == "complete":
            r.complete(lease, ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ=="))
        else:
            r.fail(lease)
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"
    assert r.list_files(i.owner_id) == []


def test_provision_queue_claims_only_live_pending_once_and_cools_down(setup_repo):
    from app.files.provisioning import ProvisionQueue

    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    queue = ProvisionQueue(sessions, clock=lambda db: now[0])
    lease = queue.claim()
    assert lease.record.identity == i
    assert queue.claim() is None
    queue.assert_live(lease)
    queue.release(lease)
    assert queue.claim() is None
    now[0] += timedelta(seconds=61)
    next_lease = queue.claim()
    with pytest.raises(UploadDependencyUnavailable):
        queue.assert_live(lease)
    queue.release(lease)
    queue.assert_live(next_lease)


@pytest.mark.parametrize("invalid", ["inactive", "failed", "envelope", "busy", "tombstone"])
def test_provision_queue_denies_unsafe_candidates(setup_repo, invalid):
    from app.files.provisioning import ProvisionQueue
    from app.files.persistence_models import EncryptedFile, UploadOperation

    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    with sessions.begin() as db:
        if invalid == "inactive":
            db.get(User, i.owner_id).is_active = False
        if invalid == "failed":
            db.get(EncryptedFile, i.file_id).status = "FAILED"
        if invalid == "envelope":
            db.get(UploadOperation, (i.owner_id, i.operation_id)).protected_envelope = "vault:v1:YQ=="
        if invalid == "busy":
            op = db.get(UploadOperation, (i.owner_id, i.operation_id))
            op.lease_token, op.lease_expires_at = uuid4(), now[0] + timedelta(seconds=120)
        if invalid == "tombstone":
            file = db.get(EncryptedFile, i.file_id)
            file.status, file.tombstoned_at = "TOMBSTONED", now[0]
    assert ProvisionQueue(sessions, clock=lambda db: now[0]).claim() is None


def test_provision_worker_does_not_activate_and_rechecks_fence(setup_repo):
    from app.files.provisioning import ProvisionQueue, ProvisionWorker
    from app.files.persistence_models import EncryptedFile

    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    calls = []

    class Provisioner:
        def ensure_key(self, file_id):
            calls.append(file_id)
            now[0] += timedelta(seconds=121)

    worker = ProvisionWorker(ProvisionQueue(sessions, clock=lambda db: now[0]), Provisioner())
    assert worker.once() is False
    assert calls == [i.file_id]
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"
    with sessions() as db:
        assert db.get(EncryptedFile, i.file_id).status == "PENDING"
    assert events == []


def test_provision_worker_success_prepares_key_without_audit_or_activation(setup_repo):
    from app.files.provisioning import ProvisionQueue, ProvisionWorker

    r, i, sessions, now, events = setup_repo
    r.reserve(i)
    calls = []

    class Provisioner:
        def ensure_key(self, file_id):
            calls.append(file_id)

    assert ProvisionWorker(ProvisionQueue(sessions, clock=lambda db: now[0]), Provisioner()).once() is True
    assert calls == [i.file_id]
    assert r.lookup(i.owner_id, i.operation_id).status == "pending"
    assert r.get_file(i.owner_id, i.file_id) is None
    assert events == []
