"""Exercise queue locks and actual restricted grants on an explicit disposable PostgreSQL database."""

from concurrent.futures import ThreadPoolExecutor
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import DBAPIError

from app.files.provisioning import ProvisionQueue, CANDIDATE_VIEW_SQL
from app.files.provision_grants import grant_statements
from app.files.repository import SqlUploadRepository
from app.files.upload_ports import UploadIdentity
from app.models import Base, User, AuthType


@pytest.fixture
def provision_pg():
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("Explicit disposable PostgreSQL TEST_DATABASE_URL required.")
    url = make_url(value)
    assert url.get_backend_name() == "postgresql" and url.database.endswith("_test")
    admin = create_engine(url)
    Base.metadata.create_all(admin)
    role = "provision_test_" + uuid4().hex
    with admin.begin() as db:
        db.exec_driver_sql(
            "CREATE OR REPLACE VIEW cloud_provision_candidates WITH (security_barrier=true) AS " + CANDIDATE_VIEW_SQL
        )
        db.exec_driver_sql("CREATE ROLE " + role + " NOLOGIN")
        for statement in grant_statements(role):
            db.exec_driver_sql(statement)
    restricted = create_engine(url, connect_args={"options": "-c role=" + role})
    sessions = sessionmaker(admin, expire_on_commit=False)
    owner = uuid4()
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="provision_" + owner.hex))
    identity = UploadIdentity(owner, uuid4(), uuid4(), "a" * 64)
    repo = SqlUploadRepository(sessions, lease_seconds=120, max_pending=3, max_active=20)
    repo.reserve(identity)
    queue = ProvisionQueue(sessionmaker(restricted))
    try:
        yield queue, repo, identity, restricted
    finally:
        restricted.dispose()
        with admin.begin() as db:
            db.exec_driver_sql("DROP OWNED BY " + role)
            db.exec_driver_sql("DROP ROLE " + role)
        admin.dispose()


def test_real_restricted_worker_claim_is_exclusive(provision_pg):
    queue, repo, identity, restricted = provision_pg
    with ThreadPoolExecutor(max_workers=6) as pool:
        claims = list(pool.map(lambda _: queue.claim(), range(6)))
    leases = [lease for lease in claims if lease is not None]
    assert sum(lease.record.identity == identity for lease in leases) == 1
    assert len({lease.record.identity for lease in leases}) == len(leases)
    for lease in leases:
        queue.assert_live(lease)
        queue.release(lease)
    assert queue.claim() is None
    assert repo.lookup(identity.owner_id, identity.operation_id).status == "pending"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT protected_envelope FROM encrypted_upload_operations",
        "SELECT canonical_manifest FROM encrypted_files",
        "SELECT * FROM auth_sessions",
        "SELECT * FROM users",
        "UPDATE encrypted_upload_operations SET status='completed'",
        "DELETE FROM encrypted_upload_operations",
        "SELECT * FROM key_versions",
    ],
)
def test_worker_has_no_artifact_auth_or_activation_privilege(provision_pg, sql):
    queue, repo, identity, restricted = provision_pg
    with restricted.begin() as db, pytest.raises(DBAPIError):
        db.execute(text(sql))
