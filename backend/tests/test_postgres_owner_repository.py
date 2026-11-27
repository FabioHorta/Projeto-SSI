"""Real PostgreSQL transaction/concurrency checks, only on an explicit disposable *_test database."""

from concurrent.futures import ThreadPoolExecutor
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, func
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.auth.audit import record_audit_event
from app.files.persistence_models import EncryptedFile
from app.files.repository import SqlUploadRepository
from app.files.upload_ports import (
    ActivationArtifacts,
    UploadIdentity,
    UploadDependencyUnavailable,
    UploadReservationConflict,
)
from app.models import Base, User, AuthType, AuditLog


@pytest.fixture
def pg_repo():
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("Explicit disposable PostgreSQL TEST_DATABASE_URL required.")
    url = make_url(value)
    assert url.get_backend_name() == "postgresql" and url.database.endswith("_test")
    engine = create_engine(url, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(engine, expire_on_commit=False)
    owner = uuid4()
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="pg_" + owner.hex))
    repo = SqlUploadRepository(sessions, lease_seconds=60, max_pending=2, max_active=2)
    identity = UploadIdentity(owner, uuid4(), uuid4(), "a" * 64)
    yield repo, identity, sessions
    engine.dispose()


def test_postgres_same_operation_reservation_and_lease_are_single(pg_repo):
    repo, identity, sessions = pg_repo
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(lambda _: repo.reserve(identity), range(8)))
    assert all(record.identity == identity for record in records)
    with ThreadPoolExecutor(max_workers=8) as pool:
        leases = list(pool.map(lambda _: repo.acquire(identity), range(8)))
    assert sum(lease is not None for lease in leases) == 1
    with sessions() as db:
        assert (
            db.scalar(
                select(func.count()).select_from(EncryptedFile).where(EncryptedFile.owner_id == identity.owner_id)
            )
            == 1
        )


def test_postgres_audit_and_activation_rollback_together(pg_repo):
    repo, identity, sessions = pg_repo
    repo.reserve(identity)
    lease = repo.acquire(identity)
    repo.checkpoint_envelope(lease, "vault:v1:YQ==")

    def broken(db, **event):
        record_audit_event(db, **event)
        raise RuntimeError("synthetic post-audit failure")

    repo.audit_writer = broken
    artifacts = ActivationArtifacts(b"{}", b"{}", b"s", "vault:v1:YQ==")
    with pytest.raises(UploadDependencyUnavailable):
        repo.complete(lease, artifacts)
    assert repo.lookup(identity.owner_id, identity.operation_id).status == "pending"
    assert repo.get_file(identity.owner_id, identity.file_id) is None
    with sessions() as db:
        assert (
            db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.resource_id == identity.file_id)) == 0
        )
    repo.audit_writer = record_audit_event
    assert repo.complete(lease, artifacts).status == "completed"
    with sessions() as db:
        assert (
            db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.resource_id == identity.file_id)) == 1
        )


def test_postgres_quotas_and_owner_scoping(pg_repo):
    repo, identity, sessions = pg_repo
    repo.reserve(identity)
    repo.reserve(UploadIdentity(identity.owner_id, uuid4(), uuid4(), "b" * 64))
    with pytest.raises(UploadReservationConflict):
        repo.reserve(UploadIdentity(identity.owner_id, uuid4(), uuid4(), "c" * 64))
    assert repo.lookup(uuid4(), identity.operation_id) is None


def test_postgres_secure_grants_allow_only_reviewed_privileges(pg_repo):
    import importlib.util
    from pathlib import Path
    from sqlalchemy import text

    spec = importlib.util.spec_from_file_location(
        "restricted_access", Path(__file__).resolve().parents[2] / "infra/restricted-access.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _, _, sessions = pg_repo
    role = "validation_" + uuid4().hex
    # PostgreSQL role creation/grants are transactional; rollback leaves no identity behind.
    with sessions().get_bind().connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(text(f"CREATE ROLE {role} NOLOGIN"))
            grant = module.grant_sql(set(module.SECURE_TABLE_PRIVILEGES))
            grant = grant.replace(" TO cloud_app;", f" TO {role};").replace(" FROM cloud_app;", f" FROM {role};")
            for statement in grant.split(";"):
                if statement.strip():
                    connection.execute(text(statement))
            for table, allowed in module.SECURE_TABLE_PRIVILEGES.items():
                expected = set(allowed.split(", "))
                for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                    actual = connection.scalar(
                        text("SELECT has_table_privilege(:role, :table, :privilege)"),
                        {"role": role, "table": "public." + table, "privilege": privilege},
                    )
                    assert actual is (privilege in expected), (table, privilege)
        finally:
            transaction.rollback()


def test_postgres_list_pages_cover_every_active_file_once_and_only_the_owners(pg_repo):
    _, identity, sessions = pg_repo
    repo = SqlUploadRepository(sessions, lease_seconds=60, max_pending=2, max_active=50)
    owner = identity.owner_id
    with sessions.begin() as db:
        stranger = uuid4()
        db.add(User(id=stranger, auth_type=AuthType.PSEUDONYM, pseudonym="pg_" + stranger.hex))
        db.flush()
        same_instant = db.scalar(select(func.now()))
        for index in range(7):
            db.add(EncryptedFile(id=uuid4(), owner_id=owner, status="ACTIVE", object_key="k" + uuid4().hex,
                                 canonical_manifest=b"{}", canonical_metadata=b"{}", signature=b"s",
                                 protected_envelope="vault:v1:YQ==", activated_at=same_instant,
                                 created_at=same_instant if index < 4 else func.now()))
        db.add(EncryptedFile(id=uuid4(), owner_id=owner, status="PENDING", object_key="k" + uuid4().hex))
        db.add(EncryptedFile(id=uuid4(), owner_id=stranger, status="ACTIVE", object_key="k" + uuid4().hex,
                             canonical_manifest=b"{}", canonical_metadata=b"{}", signature=b"s",
                             protected_envelope="vault:v1:YQ==", activated_at=same_instant))
    seen, after = [], None
    while True:
        page = repo.list_files(owner, after=after, limit=3)
        assert len(page.items) <= 3
        seen += [item.id for item in page.items]
        after = page.next_after
        if after is None:
            break
    with sessions() as db:
        expected = list(db.scalars(select(EncryptedFile.id).where(
            EncryptedFile.owner_id == owner, EncryptedFile.status == "ACTIVE"
        ).order_by(EncryptedFile.created_at, EncryptedFile.id)))
    assert seen == expected and len(seen) == 7
