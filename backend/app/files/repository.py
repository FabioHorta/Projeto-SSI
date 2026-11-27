"""Transactional reservations and fenced progress using the database clock."""

from contextlib import contextmanager
from datetime import timedelta, timezone
import re
from uuid import UUID, uuid4

from sqlalchemy import func, select, tuple_
from sqlalchemy.exc import SQLAlchemyError

from app.auth.audit import record_audit_event
from app.kms import _ciphertext
from app.models import User, AuditOutcome
from app.storage import object_key
from .interfaces import FileListItem, FileListPage
from .persistence_models import EncryptedFile, UploadOperation
from .upload_ports import (
    UploadIdentity,
    UploadRecord,
    UploadLease,
    UploadDependencyUnavailable,
    UploadReservationConflict,
)


class SqlUploadRepository:
    def __init__(
        self, session_factory, *, lease_seconds, max_pending, max_active, audit_writer=record_audit_event, clock=None
    ):
        if any(type(n) is not int or n <= 0 for n in (lease_seconds, max_pending, max_active)) or not callable(
            audit_writer
        ):
            raise ValueError("Explicit positive upload limits and an audit writer are required.")
        self.sessions = session_factory
        self.lease_seconds, self.max_pending, self.max_active = lease_seconds, max_pending, max_active
        self.audit_writer, self.clock = audit_writer, clock

    @contextmanager
    def _transaction(self):
        try:
            with self.sessions() as db:
                if self.clock is None and db.bind.dialect.name != "postgresql":
                    raise UploadDependencyUnavailable()
                with db.begin():
                    yield db
        except SQLAlchemyError:
            raise UploadDependencyUnavailable() from None

    def _now(self, db):
        value = self.clock(db) if self.clock else db.scalar(select(func.clock_timestamp()))
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    @staticmethod
    def _operation(db, owner, operation, lock=False):
        query = select(UploadOperation).where(
            UploadOperation.owner_id == owner, UploadOperation.operation_id == operation
        )
        return db.scalar(query.with_for_update() if lock else query)

    @staticmethod
    def _identity(op):
        return UploadIdentity(op.owner_id, op.operation_id, op.file_id, op.fingerprint, op.revision)

    def _record(self, db, op):
        file = db.get(EncryptedFile, op.file_id) if op.status == "completed" else None
        if file is not None:
            db.expunge(file)
        return UploadRecord(self._identity(op), op.status, op.protected_envelope, file, op.error_code)

    def lookup(self, owner_id, operation_id):
        with self._transaction() as db:
            op = self._operation(db, owner_id, operation_id)
            return self._record(db, op) if op else None

    get_operation = lookup

    def reserve(self, identity):
        if (
            identity.revision != 1
            or not all(isinstance(v, UUID) for v in (identity.owner_id, identity.operation_id, identity.file_id))
            or not re.fullmatch("[0-9a-f]{64}", identity.fingerprint)
        ):
            raise UploadReservationConflict()
        try:
            with self._transaction() as db:
                owner = db.scalar(select(User).where(User.id == identity.owner_id).with_for_update())
                if owner is None or not owner.is_active:
                    raise UploadReservationConflict()
                op = self._operation(db, identity.owner_id, identity.operation_id, True)
                if op:
                    if self._identity(op) != identity:
                        raise UploadReservationConflict()
                    return self._record(db, op)
                if db.get(EncryptedFile, identity.file_id) is not None:
                    raise UploadReservationConflict()
                pending = db.scalar(
                    select(func.count())
                    .select_from(EncryptedFile)
                    .where(EncryptedFile.owner_id == identity.owner_id, EncryptedFile.status == "PENDING")
                )
                active = db.scalar(
                    select(func.count())
                    .select_from(EncryptedFile)
                    .where(EncryptedFile.owner_id == identity.owner_id, EncryptedFile.status == "ACTIVE")
                )
                if pending >= self.max_pending or pending + active >= self.max_active:
                    raise UploadReservationConflict()
                file = EncryptedFile(
                    id=identity.file_id, owner_id=identity.owner_id, revision=1, object_key=object_key(identity.file_id)
                )
                db.add(file)
                db.flush()
                op = UploadOperation(
                    owner_id=identity.owner_id,
                    operation_id=identity.operation_id,
                    file_id=identity.file_id,
                    revision=1,
                    fingerprint=identity.fingerprint,
                )
                db.add(op)
                db.flush()
                return self._record(db, op)
        except UploadDependencyUnavailable:
            # An integrity race is resolved only by authoritative owner-scoped reads;
            # all other unknown outcomes remain unavailable.
            existing = self.lookup(identity.owner_id, identity.operation_id)
            if existing is not None:
                if existing.identity != identity:
                    raise UploadReservationConflict() from None
                return existing
            with self._transaction() as db:
                if db.get(EncryptedFile, identity.file_id) is not None:
                    raise UploadReservationConflict() from None
            raise

    def acquire(self, identity):
        with self._transaction() as db:
            op = self._operation(db, identity.owner_id, identity.operation_id, True)
            if op is None or self._identity(op) != identity:
                raise UploadReservationConflict()
            file = db.scalar(select(EncryptedFile).where(EncryptedFile.id == identity.file_id).with_for_update())
            now = self._now(db)
            expiry = op.lease_expires_at
            if expiry is not None and expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if (
                op.status != "pending"
                or file.status != "PENDING"
                or file.tombstoned_at is not None
                or (expiry is not None and expiry > now)
            ):
                return None
            op.lease_token, op.lease_expires_at = uuid4(), now + timedelta(seconds=self.lease_seconds)
            op.updated_at = now
            return UploadLease(self._record(db, op), op.lease_token)

    def _live(self, db, lease):
        i = lease.record.identity
        op = self._operation(db, i.owner_id, i.operation_id, True)
        if op is None or self._identity(op) != i:
            raise UploadDependencyUnavailable()
        file = db.scalar(
            select(EncryptedFile)
            .where(EncryptedFile.id == i.file_id, EncryptedFile.owner_id == i.owner_id)
            .with_for_update()
        )
        expiry = op.lease_expires_at
        if expiry is not None and expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if (
            op.status != "pending"
            or op.lease_token != lease.token
            or expiry is None
            or expiry <= self._now(db)
            or file is None
            or file.status != "PENDING"
            or file.tombstoned_at is not None
        ):
            raise UploadDependencyUnavailable()
        return op, file

    def assert_live(self, lease):
        with self._transaction() as db:
            self._live(db, lease)

    def checkpoint_envelope(self, lease, envelope):
        try:
            _ciphertext(envelope)
        except ValueError:
            raise UploadDependencyUnavailable() from None
        with self._transaction() as db:
            op, file = self._live(db, lease)
            if op.protected_envelope is not None and op.protected_envelope != envelope:
                raise UploadReservationConflict()
            op.protected_envelope = envelope
            op.updated_at = self._now(db)

    def _audit(self, db, op, success):
        try:
            self.audit_writer(
                db,
                actor_id=op.owner_id,
                actor_label=None,
                action="file.upload.completed" if success else "file.upload.failed",
                resource_type="encrypted_file",
                resource_id=op.file_id,
                outcome=AuditOutcome.SUCCESS if success else AuditOutcome.ERROR,
                event_metadata={"operation_id": str(op.operation_id), "revision": op.revision},
                commit=False,
            )
        except Exception:
            raise UploadDependencyUnavailable() from None

    def complete(self, lease, artifacts):
        with self._transaction() as db:
            op, file = self._live(db, lease)
            if op.protected_envelope is None or op.protected_envelope != artifacts.envelope:
                raise UploadReservationConflict()
            if not all(
                isinstance(v, bytes) and v
                for v in (artifacts.canonical_manifest, artifacts.canonical_metadata, artifacts.signature)
            ):
                raise UploadDependencyUnavailable()
            self._audit(db, op, True)
            self._live(db, lease)
            file.canonical_manifest, file.canonical_metadata, file.signature = (
                artifacts.canonical_manifest,
                artifacts.canonical_metadata,
                artifacts.signature,
            )
            file.protected_envelope, file.status, file.activated_at = artifacts.envelope, "ACTIVE", self._now(db)
            op.status, op.completed_at = "completed", self._now(db)
            op.updated_at = op.completed_at
            op.lease_token = op.lease_expires_at = None
            db.flush()
            return self._record(db, op)

    def fail(self, lease):
        with self._transaction() as db:
            op, file = self._live(db, lease)
            self._audit(db, op, False)
            self._live(db, lease)
            file.status, op.status, op.error_code = "FAILED", "failed", "UPLOAD_FAILED"
            op.completed_at = op.updated_at = self._now(db)
            op.lease_token = op.lease_expires_at = None
            db.flush()
            return self._record(db, op)

    def release(self, lease):
        with self._transaction() as db:
            i = lease.record.identity
            op = self._operation(db, i.owner_id, i.operation_id, True)
            if op and self._identity(op) == i and op.lease_token == lease.token:
                op.lease_token = op.lease_expires_at = None
                op.updated_at = self._now(db)

    def get_file(self, owner_id, file_id):
        with self._transaction() as db:
            file = db.scalar(
                select(EncryptedFile).where(
                    EncryptedFile.owner_id == owner_id, EncryptedFile.id == file_id, EncryptedFile.status == "ACTIVE"
                )
            )
            if file:
                db.expunge(file)
            return file

    def list_files(self, owner_id, *, after=None, limit):
        if type(limit) is not int or limit <= 0:
            raise ValueError("A positive page limit is required.")
        f = EncryptedFile
        query = select(f.id, f.owner_id, f.status, f.revision, f.sharing_mode, f.created_at).where(
            f.owner_id == owner_id, f.status == "ACTIVE"
        )
        if after is not None:
            query = query.where(tuple_(f.created_at, f.id) > tuple_(*after))
        with self._transaction() as db:
            rows = db.execute(query.order_by(f.created_at, f.id).limit(limit + 1)).all()
        items = [FileListItem(**row._mapping) for row in rows[:limit]]
        more = len(rows) > limit
        return FileListPage(items, (items[-1].created_at, items[-1].id) if more else None)
