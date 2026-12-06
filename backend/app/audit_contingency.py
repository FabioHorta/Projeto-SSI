"""Durable local contingency for unconfirmed audit writes; explicit, idempotent recovery."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from contextlib import contextmanager

from sqlalchemy import select, text, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError


class ContingencyConflict(SQLAlchemyError):
    pass


class AuditContingencyJournal:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute():
            raise SQLAlchemyError('Audit contingency requires an absolute persistent path.')
        try:
            with self._connect() as db:
                db.execute('CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL, receipt INTEGER)')
                db.execute('CREATE TABLE IF NOT EXISTS incidents (id TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY (id, digest))')
            os.chmod(self.path, 0o600)
        except (OSError, sqlite3.Error):
            raise SQLAlchemyError('Audit contingency storage unavailable.') from None

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db:
                yield db
        finally:
            db.close()

    def record(self, identifier, payload):
        if not isinstance(payload, bytes) or not 0 < len(payload) <= 64 * 1024:
            raise SQLAlchemyError('Invalid contingency payload.')
        digest = hashlib.sha256(payload).hexdigest()
        try:
            with self._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                existing = db.execute('SELECT digest, receipt FROM events WHERE id=?', (identifier,)).fetchone()
                conflict = existing is not None and existing[0] != digest
                if conflict:
                    db.execute('INSERT OR IGNORE INTO incidents VALUES (?, ?)', (identifier, digest))
                elif existing is None:
                    db.execute('INSERT INTO events VALUES (?, ?, ?, NULL)', (identifier, payload, digest))
            if conflict:
                raise ContingencyConflict('Conflicting audit contingency event ID; operator review required.')
            return existing[1] if existing else None
        except sqlite3.Error:
            raise SQLAlchemyError('Audit contingency could not be persisted.') from None

    def has_incidents(self):
        try:
            with self._connect() as db:
                return db.execute('SELECT 1 FROM incidents LIMIT 1').fetchone() is not None
        except sqlite3.Error:
            raise SQLAlchemyError('Audit contingency cannot be checked.') from None

    def pending(self):
        try:
            with self._connect() as db:
                rows = db.execute('SELECT id, payload, digest FROM events WHERE receipt IS NULL ORDER BY rowid').fetchall()
        except sqlite3.Error:
            raise SQLAlchemyError('Audit contingency cannot be read.') from None
        for _, payload, digest in rows:
            if hashlib.sha256(payload).hexdigest() != digest:
                raise ContingencyConflict('Audit contingency content was altered.')
        return rows

    def blocked(self):
        return self.has_incidents() or bool(self.pending())

    def acknowledge(self, identifier, receipt):
        try:
            with self._connect() as db:
                db.execute('UPDATE events SET receipt=? WHERE id=? AND receipt IS NULL', (receipt, identifier))
        except sqlite3.Error:
            raise SQLAlchemyError('Audit contingency acknowledgement unavailable.') from None


def configured_journal():
    path = os.environ.get('AUDIT_CONTINGENCY_PATH')
    return AuditContingencyJournal(path) if path else None


def track_transaction_event(db, journal, identifier, payload):
    """Keep the candidate attached to the live connection until the root transaction ends."""
    connection_info = db.connection().info
    connection_info.setdefault('ssi_audit_candidates', {})[identifier] = (journal, payload)
    db.info.setdefault('ssi_audit_connections', []).append((connection_info, identifier))


@event.listens_for(Engine, 'handle_error')
def retain_uncertain_transaction(context):
    if context.connection is None:
        return
    candidates = context.connection.info.get('ssi_audit_candidates', {})
    for identifier, (journal, payload) in list(candidates.items()):
        journal.record(identifier, payload)


@event.listens_for(Session, 'after_transaction_end')
def clear_completed_transaction_tracking(db, transaction):
    if transaction.parent is not None:
        return
    for connection_info, identifier in db.info.pop('ssi_audit_connections', []):
        connection_info.get('ssi_audit_candidates', {}).pop(identifier, None)


def recover_pending(db, journal):
    from app.auth.audit import _ADVISORY_LOCK_ID, _append_audit_event
    from app.models import AuditLog, AuditOutcome
    if journal.has_incidents():
        raise ContingencyConflict('Audit contingency has unresolved incidents.')
    recovered = 0
    for identifier, payload, digest in journal.pending():
        original = json.loads(payload)
        request_id = 'contingency:' + identifier
        with db.begin():
            db.execute(text('SELECT pg_advisory_xact_lock(:lock)'), {'lock': _ADVISORY_LOCK_ID})
            receipt = db.scalar(select(AuditLog).where(AuditLog.request_id == request_id))
            if receipt is not None:
                if receipt.action != 'audit.contingency.recovered' or receipt.event_metadata.get('event_sha256') != digest:
                    raise ContingencyConflict('Committed contingency receipt conflicts with pending event.')
            else:
                receipt = _append_audit_event(db, actor_id=None, actor_label='audit_recovery',
                    action='audit.contingency.recovered', resource_type='audit', resource_id=None,
                    outcome=AuditOutcome.ERROR, request_id=request_id, commit=False,
                    event_metadata={'event_sha256': digest, 'original_action': original.get('action'),
                                    'operation_result': 'UNCONFIRMED'})
            receipt_id = receipt.id
        journal.acknowledge(identifier, receipt_id)
        recovered += 1
    return recovered
