"""Separate provisioner queue: projected state only, fenced leases, no file activation or deletion."""

from contextlib import contextmanager
from datetime import timedelta, timezone
from uuid import uuid4

from sqlalchemy import select, update, func, or_, table, column
from sqlalchemy.exc import SQLAlchemyError

from .persistence_models import UploadOperation
from .upload_ports import UploadIdentity, UploadRecord, UploadLease, UploadDependencyUnavailable

OP = UploadOperation.__table__
CANDIDATE_VIEW_SQL = """SELECT o.owner_id, o.operation_id, o.file_id, o.revision, o.fingerprint
FROM encrypted_upload_operations o
JOIN encrypted_files f ON f.id=o.file_id AND f.owner_id=o.owner_id
JOIN users u ON u.id=o.owner_id
WHERE o.status='pending' AND o.revision=1 AND o.protected_envelope IS NULL
AND f.status='PENDING' AND f.revision=1 AND f.sharing_mode='owner_only'
AND f.tombstoned_at IS NULL AND u.is_active=true"""
CANDIDATES = table(
    "cloud_provision_candidates",
    *(column(name, OP.c[name].type) for name in ("owner_id", "operation_id", "file_id", "revision", "fingerprint")),
)


class ProvisionQueue:
    def __init__(self, session_factory, *, clock=None):
        self.sessions, self.clock = session_factory, clock

    @contextmanager
    def _transaction(self):
        try:
            with self.sessions.begin() as db:
                if self.clock is None and db.bind.dialect.name != "postgresql":
                    raise UploadDependencyUnavailable()
                yield db
        except SQLAlchemyError:
            raise UploadDependencyUnavailable() from None

    def _now(self, db):
        value = self.clock(db) if self.clock else db.scalar(select(func.clock_timestamp()))
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    @staticmethod
    def _query():
        # Explicit projection avoids granting the worker access to encrypted artifacts or auth records.
        return select(
            CANDIDATES.c.owner_id,
            CANDIDATES.c.operation_id,
            CANDIDATES.c.file_id,
            CANDIDATES.c.revision,
            CANDIDATES.c.fingerprint,
            OP.c.lease_token,
            OP.c.lease_expires_at,
            OP.c.provision_attempted_at,
        ).select_from(
            OP.join(
                CANDIDATES, (CANDIDATES.c.owner_id == OP.c.owner_id) & (CANDIDATES.c.operation_id == OP.c.operation_id)
            )
        )

    def claim(self):
        with self._transaction() as db:
            now = self._now(db)
            query = (
                self._query()
                .where(
                    or_(OP.c.lease_expires_at.is_(None), OP.c.lease_expires_at <= now),
                    or_(
                        OP.c.provision_attempted_at.is_(None),
                        OP.c.provision_attempted_at <= now - timedelta(seconds=60),
                    ),
                )
                .order_by(OP.c.updated_at, OP.c.operation_id)
                .limit(1)
                .with_for_update(of=OP, skip_locked=True)
            )
            row = db.execute(query).mappings().first()
            if row is None:
                return None
            token = uuid4()
            db.execute(
                update(OP)
                .where(OP.c.owner_id == row.owner_id, OP.c.operation_id == row.operation_id)
                .values(
                    lease_token=token,
                    lease_expires_at=now + timedelta(seconds=120),
                    provision_attempted_at=now,
                    updated_at=now,
                )
            )
            identity = UploadIdentity(row.owner_id, row.operation_id, row.file_id, row.fingerprint, row.revision)
            return UploadLease(UploadRecord(identity), token)

    def assert_live(self, lease):
        with self._transaction() as db:
            i = lease.record.identity
            row = db.execute(
                self._query()
                .where(
                    OP.c.owner_id == i.owner_id,
                    OP.c.operation_id == i.operation_id,
                    CANDIDATES.c.file_id == i.file_id,
                    CANDIDATES.c.revision == i.revision,
                    CANDIDATES.c.fingerprint == i.fingerprint,
                    OP.c.lease_token == lease.token,
                    OP.c.lease_expires_at > self._now(db),
                )
                .with_for_update(of=OP)
            ).first()
            if row is None:
                raise UploadDependencyUnavailable()

    def release(self, lease):
        with self._transaction() as db:
            i = lease.record.identity
            db.execute(
                update(OP)
                .where(
                    OP.c.owner_id == i.owner_id, OP.c.operation_id == i.operation_id, OP.c.lease_token == lease.token
                )
                .values(lease_token=None, lease_expires_at=None, updated_at=self._now(db))
            )


class ProvisionWorker:
    def __init__(self, queue, provisioner):
        self.queue, self.provisioner = queue, provisioner

    def once(self):
        lease = self.queue.claim()
        if lease is None:
            return False
        try:
            self.queue.assert_live(lease)
            self.provisioner.ensure_key(lease.record.file_id)
            self.queue.assert_live(lease)
            return True
        except Exception:
            return False  # Unknown external effects stay pending; never expose credential-bearing diagnostics.
        finally:
            self.queue.release(lease)
