"""Restart-safe publication and independently retained checkpoint observations."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3

from .audit_verify import create_checkpoint, verify_chain, verify_checkpoint
from .audit_checkpoints import (
    CheckpointAlreadyStored,
    CheckpointUnavailable,
    checkpoint_name,
)


class CheckpointState:
    def __init__(self, path, *, read_only=False):
        self.path, self.read_only = Path(path), read_only
        if not self.path.is_absolute():
            raise ValueError('Checkpoint state requires an absolute durable path.')
        if not read_only:
            with self.connection() as db:
                db.execute('CREATE TABLE IF NOT EXISTS state (slot INTEGER PRIMARY KEY CHECK(slot=1), sequence INTEGER NOT NULL, pending BLOB, last_document BLOB, last_object TEXT)')
                db.execute('INSERT OR IGNORE INTO state VALUES (1, 0, NULL, NULL, NULL)')

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True, timeout=10) if self.read_only else sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            if not self.read_only:
                db.execute('PRAGMA synchronous=FULL')
            with db:
                yield db
        finally:
            db.close()

    def load(self):
        with self.connection() as db:
            return dict(db.execute('SELECT * FROM state WHERE slot=1').fetchone())

    def prepare(self, sequence, document):
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('UPDATE state SET pending=? WHERE slot=1 AND sequence=? AND pending IS NULL', (document, sequence))
            row = db.execute('SELECT sequence,pending FROM state WHERE slot=1').fetchone()
            if row['sequence'] != sequence or row['pending'] is None:
                raise CheckpointUnavailable('Concurrent checkpoint state change; retry required.')
            return row['pending']

    def confirm(self, document, name):
        with self.connection() as db:
            changed = db.execute('UPDATE state SET sequence=sequence+1,pending=NULL,last_document=?,last_object=? WHERE slot=1 AND pending=?',
                                 (document, name, document)).rowcount
            if not changed and db.execute('SELECT last_document FROM state WHERE slot=1').fetchone()[0] != document:
                raise CheckpointUnavailable('Checkpoint confirmation conflicts with current state.')

    def remember(self, document, name):
        body = json.loads(document)['checkpoint']
        with self.connection() as db:
            db.execute('UPDATE state SET sequence=?,pending=NULL,last_document=?,last_object=? WHERE slot=1',
                       (body['sequence'] + 1, document, name))


class DualCheckpointStore:
    """Require the same immutable checkpoint and sequence inventory in both stores."""

    def __init__(self, *, writers, readers):
        if len(readers) != 2 or (writers and len(writers) != 2):
            raise ValueError('Dual checkpoint storage requires two readers and either zero or two writers.')
        if any(not callable(getattr(store, 'read', None))
               or not callable(getattr(store, 'list_sequence', None)) for store in readers):
            raise ValueError('Both checkpoint readers must support reads and sequence listings.')
        if writers and any(not callable(getattr(store, 'put', None)) for store in writers):
            raise ValueError('Both checkpoint writers must support immutable writes.')
        self.writers, self.readers = tuple(writers), tuple(readers)

    def put(self, chain_id, sequence, document):
        if not self.writers:
            raise CheckpointUnavailable('Checkpoint store has no write access.')
        name = checkpoint_name(chain_id, sequence, document)
        for writer in self.writers:
            try:
                written_name = writer.put(chain_id, sequence, document)
            except CheckpointAlreadyStored:
                continue
            if written_name != name:
                raise CheckpointUnavailable('Checkpoint destinations returned different object names.')
        if self.read(name) != document:
            raise CheckpointUnavailable('Checkpoint destinations differ after publication.')
        return name

    def read(self, name):
        match = re.fullmatch(
            r'([a-z0-9][a-z0-9-]{0,62})/([0-9]{12})-[0-9a-f]{64}\.json', name
        ) if isinstance(name, str) else None
        if match is None:
            raise CheckpointUnavailable('Checkpoint object name is invalid.')
        chain_id, sequence = match.group(1), int(match.group(2))
        documents = [store.read(name) for store in self.readers]
        if documents[0] != documents[1]:
            raise CheckpointUnavailable('Checkpoint bytes diverge between destinations.')
        inventories = [store.list_sequence(chain_id, sequence) for store in self.readers]
        if inventories[0] != inventories[1]:
            raise CheckpointUnavailable('Checkpoint sequence inventories diverge between destinations.')
        if len(inventories[0]) != 1 or inventories[0][0] != name:
            raise CheckpointUnavailable('Checkpoint sequence contains a fork or unexpected object.')
        try:
            if checkpoint_name(chain_id, sequence, documents[0]) != name:
                raise CheckpointUnavailable('Checkpoint bytes do not match their object name.')
        except ValueError:
            raise CheckpointUnavailable('Checkpoint bytes are outside the approved bounds.') from None
        return documents[0]

    @staticmethod
    def name(chain_id, sequence, document):
        return checkpoint_name(chain_id, sequence, document)


class CheckpointPublisher:
    def __init__(self, state, store, private_key, chain_id):
        self.state, self.store, self.private_key, self.chain_id = state, store, private_key, chain_id

    def step(self, rows):
        rows = list(rows)
        state = self.state.load()
        if state['last_document'] is not None:
            if self.store.read(state['last_object']) != state['last_document']:
                raise CheckpointUnavailable('Previously published checkpoint has changed.')
            problem = verify_checkpoint(state['last_document'], self.private_key.public_key(), rows,
                                        expected_chain_id=self.chain_id)
            if problem:
                raise CheckpointUnavailable(problem)
        document = state['pending']
        if document is None:
            report = verify_chain(rows)
            if not report.ok or report.last_id is None:
                raise CheckpointUnavailable('A valid non-empty audit chain is required.')
            document = self.state.prepare(state['sequence'], create_checkpoint(report,
                chain_id=self.chain_id, sequence=state['sequence'], private_key=self.private_key))
        body = json.loads(document)['checkpoint']
        problem = verify_checkpoint(document, self.private_key.public_key(), rows, expected_chain_id=self.chain_id)
        if problem:
            raise CheckpointUnavailable(problem)
        try:
            name = self.store.put(self.chain_id, body['sequence'], document)
        except CheckpointAlreadyStored:
            name = self.store.name(self.chain_id, body['sequence'], document)
        if self.store.read(name) != document:
            raise CheckpointUnavailable('Published checkpoint readback differs from the signed bytes.')
        self.state.confirm(document, name)
        return {'ok': True, 'sequence': body['sequence'], 'last_id': body['last_id']}


class CheckpointMonitor:
    def __init__(self, state, store, public_key, chain_id, *, max_age_seconds=180, orphan_seconds=300):
        self.state, self.store, self.public_key, self.chain_id = state, store, public_key, chain_id
        self.max_age_seconds, self.orphan_seconds = max_age_seconds, orphan_seconds

    def check(self, publisher_state, rows, *, now=None):
        now, rows = now or datetime.now(timezone.utc), list(rows)
        document, name = publisher_state['last_document'], publisher_state['last_object']
        if document is None or self.store.read(name) != document:
            raise CheckpointUnavailable('Latest external checkpoint is absent or different.')
        previous = self.state.load()['last_document']
        sequence = json.loads(previous)['checkpoint']['sequence'] if previous else 0
        problem = verify_checkpoint(document, self.public_key, rows, expected_chain_id=self.chain_id,
                                    minimum_sequence=sequence, max_age_seconds=self.max_age_seconds, now=now)
        if problem:
            raise CheckpointUnavailable(problem)
        body = json.loads(document)['checkpoint']
        if previous is not None:
            if body['sequence'] == sequence and document != previous:
                raise CheckpointUnavailable('Conflicting checkpoint at an independently observed sequence.')
            previous_body = json.loads(previous)['checkpoint']
            if body['sequence'] > sequence and body['last_id'] < previous_body['last_id']:
                raise CheckpointUnavailable('Checkpoint anchor moved backwards from the independent reference.')
            if body['sequence'] > sequence and body['last_id'] == previous_body['last_id'] \
                    and body['last_hash'] != previous_body['last_hash']:
                raise CheckpointUnavailable('Checkpoint conflicts with the independently retained anchor.')
            problem = verify_checkpoint(previous, self.public_key, rows, expected_chain_id=self.chain_id)
            if problem:
                raise CheckpointUnavailable(problem)
        # Retain this valid reference independently even when an operational alert is raised below.
        self.state.remember(document, name)
        outstanding = {}
        for row in rows:
            outcome = getattr(row.outcome, 'value', row.outcome)
            if outcome != 'SUCCESS':
                continue
            if row.action in {'file.delete.intent', 'shared_file.delete.intent'}:
                key = (row.resource_type, str(row.resource_id))
                outstanding.setdefault(key, []).append(row.event_timestamp)
            elif row.action in {'file.delete.completed', 'shared_file.delete.completed'}:
                key = (row.resource_type, str(row.resource_id))
                pending = outstanding.get(key)
                if pending:
                    pending.pop(0)
                    if not pending:
                        del outstanding[key]
        for timestamps in outstanding.values():
            for timestamp in timestamps:
                timestamp = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp
                if (now - timestamp).total_seconds() > self.orphan_seconds:
                    raise CheckpointUnavailable('An unmatched deletion intent exceeded the result deadline.')
        return {'ok': True, 'sequence': body['sequence'], 'last_id': body['last_id']}
