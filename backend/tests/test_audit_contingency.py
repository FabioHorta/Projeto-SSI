"""Durability, fail-closed gating and idempotent audit recovery."""
import uuid

import pytest
from sqlalchemy import select

from app.audit_contingency import AuditContingencyJournal, ContingencyConflict, recover_pending
from app.auth.audit import record_audit_event
from app.models import AuditLog, AuditOutcome
import test_sessions as session_fixtures

engine = session_fixtures.engine
session_factory = session_fixtures.session_factory


def test_journal_survives_restart_and_refuses_conflicting_event_id(tmp_path):
    location = tmp_path / 'audit.sqlite3'
    journal = AuditContingencyJournal(location)
    identifier = str(uuid.uuid4())
    assert not journal.blocked()
    journal.record(identifier, b'{"action":"file.delete.intent"}')
    restarted = AuditContingencyJournal(location)
    assert restarted.blocked()
    restarted.record(identifier, b'{"action":"file.delete.intent"}')
    assert len(restarted.pending()) == 1
    with pytest.raises(ContingencyConflict):
        restarted.record(identifier, b'{"action":"different"}')
    assert restarted.has_incidents()


def test_unavailable_audit_is_durable_and_new_operations_are_suspended(tmp_path, session_factory, monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError
    journal = AuditContingencyJournal(tmp_path / 'audit.sqlite3')
    monkeypatch.setenv('AUDIT_CONTINGENCY_PATH', str(journal.path))
    values = dict(actor_id=None, actor_label=None, action='synthetic.operation',
                  resource_type='file', resource_id=None, outcome=AuditOutcome.SUCCESS)
    from app.auth import audit
    original = audit._append_audit_event
    def broken(*args, **kwargs):
        raise SQLAlchemyError('synthetic unavailable audit')
    monkeypatch.setattr(audit, '_append_audit_event', broken)
    with session_factory() as db, pytest.raises(SQLAlchemyError):
        record_audit_event(db, **values)
    assert len(journal.pending()) == 1
    monkeypatch.setattr(audit, '_append_audit_event', original)
    with session_factory() as db, pytest.raises(SQLAlchemyError, match='contingency'):
        record_audit_event(db, **values)
    assert len(journal.pending()) == 1
    with session_factory() as db:
        assert recover_pending(db, journal) == 1
        recovered = db.scalar(select(AuditLog).where(AuditLog.action == 'audit.contingency.recovered'))
        assert recovered.event_metadata['operation_result'] == 'UNCONFIRMED'
    assert not journal.blocked()
    with session_factory() as db:
        assert recover_pending(db, journal) == 0
        record_audit_event(db, **values)


def test_recovery_after_committed_receipt_does_not_duplicate_event(tmp_path, session_factory):
    journal = AuditContingencyJournal(tmp_path / 'audit.sqlite3')
    identifier = str(uuid.uuid4())
    journal.record(identifier, b'{"action":"synthetic.pending"}')
    class CrashBeforeAck:
        def __getattr__(self, name):
            return getattr(journal, name)
        def acknowledge(self, *args):
            raise OSError('synthetic crash after SQL commit')
    with session_factory() as db, pytest.raises(OSError):
        recover_pending(db, CrashBeforeAck())
    with session_factory() as db:
        assert recover_pending(db, journal) == 1
        rows = list(db.scalars(select(AuditLog).where(AuditLog.request_id == 'contingency:' + identifier)))
        assert len(rows) == 1


@pytest.mark.parametrize('context_commit', [False, True])
def test_outer_transaction_commit_failure_retains_the_audit_candidate(tmp_path, session_factory, monkeypatch, context_commit):
    import psycopg
    from sqlalchemy.exc import SQLAlchemyError
    journal = AuditContingencyJournal(tmp_path / 'outer-commit.sqlite3')
    monkeypatch.setenv('AUDIT_CONTINGENCY_PATH', str(journal.path))
    values = dict(actor_id=None, actor_label=None, action='synthetic.outer.commit',
                  resource_type='file', resource_id=None, outcome=AuditOutcome.SUCCESS, commit=False)
    dialect = session_factory.kw['bind'].dialect
    original = dialect.do_commit
    def broken(connection):
        raise psycopg.OperationalError('synthetic commit acknowledgement lost')
    with session_factory() as db:
        if context_commit:
            with pytest.raises(SQLAlchemyError), db.begin():
                record_audit_event(db, **values)
                monkeypatch.setattr(dialect, 'do_commit', broken)
        else:
            record_audit_event(db, **values)
            monkeypatch.setattr(dialect, 'do_commit', broken)
            with pytest.raises(SQLAlchemyError):
                db.commit()
        monkeypatch.setattr(dialect, 'do_commit', original)
        db.rollback()
    assert len(journal.pending()) == 1
    with session_factory() as db:
        assert recover_pending(db, journal) == 1


def test_successful_outer_commit_does_not_leave_contingency_or_leak_tracking(tmp_path, session_factory, monkeypatch):
    journal = AuditContingencyJournal(tmp_path / 'success.sqlite3')
    monkeypatch.setenv('AUDIT_CONTINGENCY_PATH', str(journal.path))
    with session_factory() as db, db.begin():
        record_audit_event(db, actor_id=None, actor_label=None, action='synthetic.commit.success',
                          resource_type='file', resource_id=None, outcome=AuditOutcome.SUCCESS, commit=False)
    assert not journal.blocked()
