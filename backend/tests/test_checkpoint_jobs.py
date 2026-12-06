from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.audit_checkpoints import CheckpointAlreadyStored, CheckpointUnavailable, checkpoint_name
from app.checkpoint_jobs import (
    CheckpointMonitor,
    CheckpointPublisher,
    CheckpointState,
    DualCheckpointStore,
)
from app.audit_verify import create_checkpoint, verify_chain
from app.auth.audit import GENESIS_HASH, canonical_event_bytes, chain_hash
from test_audit_verify import build_chain, ACTIONS


class Store:
    def __init__(self):
        self.objects, self.fail = {}, False
    def put(self, chain, sequence, document):
        if self.fail:
            raise CheckpointUnavailable('synthetic outage')
        name = f'{chain}/{sequence}'
        if name in self.objects:
            raise CheckpointAlreadyStored()
        self.objects[name] = document
        return name
    def read(self, name):
        if self.fail or name not in self.objects:
            raise CheckpointUnavailable('synthetic read outage')
        return self.objects[name]
    def name(self, chain, sequence, document):
        return f'{chain}/{sequence}'


class AddressableStore:
    def __init__(self):
        self.objects, self.fail = {}, False

    def put(self, chain, sequence, document):
        if self.fail:
            raise CheckpointUnavailable('synthetic outage')
        name = checkpoint_name(chain, sequence, document)
        if name in self.objects:
            raise CheckpointAlreadyStored()
        self.objects[name] = document
        return name

    def read(self, name):
        if name not in self.objects:
            raise CheckpointUnavailable('synthetic object missing')
        return self.objects[name]

    def list_sequence(self, chain, sequence):
        prefix = f'{chain}/{sequence:012d}-'
        return sorted(name for name in self.objects if name.startswith(prefix))


def rehash(rows):
    previous = GENESIS_HASH
    result = []
    for row in rows:
        fields = dict(event_timestamp=row.event_timestamp, actor_id=row.actor_id,
                      actor_label=row.actor_label, action=row.action, resource_type=row.resource_type,
                      resource_id=row.resource_id, outcome=row.outcome, event_metadata=row.event_metadata,
                      ip_address=row.ip_address, request_id=row.request_id)
        current = chain_hash(previous, canonical_event_bytes(**fields))
        result.append(replace(row, prev_hash=previous, record_hash=current))
        previous = current
    return result


def test_publisher_retains_exact_pending_bytes_across_outage_and_restart(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    state = CheckpointState(tmp_path / 'publisher.sqlite3')
    publisher = CheckpointPublisher(state, store, key, 'audit-main')
    rows = build_chain(ACTIONS)
    store.fail = True
    with pytest.raises(CheckpointUnavailable):
        publisher.step(rows)
    pending = state.load()['pending']
    assert pending and json.loads(pending)['checkpoint']['sequence'] == 0
    store.fail = False
    restarted = CheckpointPublisher(CheckpointState(state.path), store, key, 'audit-main')
    assert restarted.step(rows)['sequence'] == 0
    assert store.objects['audit-main/0'] == pending
    assert state.load()['pending'] is None
    assert restarted.step(rows)['sequence'] == 1


def test_duplicate_publication_after_crash_is_confirmed_by_exact_readback(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    state = CheckpointState(tmp_path / 'publisher.sqlite3')
    publisher = CheckpointPublisher(state, store, key, 'audit-main')
    rows = build_chain(ACTIONS)
    original = state.confirm
    state.confirm = lambda *a: (_ for _ in ()).throw(OSError('synthetic crash'))
    with pytest.raises(OSError):
        publisher.step(rows)
    state.confirm = original
    assert publisher.step(rows)['sequence'] == 0


def test_monitor_retains_independent_reference_and_reports_staleness_and_rollback(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    independent = CheckpointState(tmp_path / 'monitor.sqlite3')
    monitor = CheckpointMonitor(independent, store, key.public_key(), 'audit-main', max_age_seconds=180)
    rows = build_chain(['file.upload', 'file.download'])
    publisher.step(rows)
    first = publisher.state.load()
    now = datetime.fromisoformat(json.loads(first['last_document'])['checkpoint']['created_at'])
    assert monitor.check(first, rows, now=now)['ok']
    with pytest.raises(CheckpointUnavailable, match='stale'):
        monitor.check(first, rows, now=now + timedelta(seconds=181))
    publisher.step(rows)
    assert monitor.check(publisher.state.load(), rows, now=now)['ok']
    with pytest.raises(CheckpointUnavailable, match='sequence'):
        monitor.check(first, rows, now=now)


def test_monitor_rejects_missing_external_object_and_orphan_intent(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'monitor.sqlite3'), store, key.public_key(), 'audit-main', max_age_seconds=180)
    rows = build_chain(['file.delete.intent'])
    publisher.step(rows)
    now = datetime.now(timezone.utc)
    with pytest.raises(CheckpointUnavailable, match='unmatched'):
        monitor.check(publisher.state.load(), rows, now=now)
    store.objects.clear()
    with pytest.raises(CheckpointUnavailable):
        monitor.check(publisher.state.load(), rows, now=now)


def test_monitor_rejects_newer_sequence_with_older_anchor(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'monitor.sqlite3'), store, key.public_key(),
                                'audit-main', max_age_seconds=3600)
    rows = build_chain(['file.upload', 'file.download'])
    publisher.step(rows)
    assert monitor.check(publisher.state.load(), rows)['ok']

    older = create_checkpoint(verify_chain(rows[:1]), chain_id='audit-main', sequence=1, private_key=key)
    store.objects['audit-main/1'] = older
    with pytest.raises(CheckpointUnavailable, match='backwards'):
        monitor.check({'last_document': older, 'last_object': 'audit-main/1'}, rows)


def test_monitor_rejects_a_conflicting_checkpoint_at_the_trusted_sequence(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'monitor.sqlite3'), store, key.public_key(),
                                'audit-main', max_age_seconds=3600)
    rows = build_chain(['file.upload', 'file.download'])
    publisher.step(rows)
    assert monitor.check(publisher.state.load(), rows)['ok']

    fork = build_chain(['file.upload', 'file.download.denied'])
    conflict = create_checkpoint(verify_chain(fork), chain_id='audit-main', sequence=0, private_key=key)
    store.objects['audit-main/0'] = conflict
    with pytest.raises(CheckpointUnavailable, match='Conflicting checkpoint'):
        monitor.check({'last_document': conflict, 'last_object': 'audit-main/0'}, fork)


def test_monitor_matches_shared_deletion_completion_and_preserves_oldest_intent(tmp_path):
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'monitor.sqlite3'), store, key.public_key(),
                                'audit-main', max_age_seconds=3600, orphan_seconds=300)
    rows = build_chain(['shared_file.delete.intent', 'file.delete.completed'])
    resource_id = rows[0].resource_id
    rows[0] = replace(rows[0], resource_type='shared_file')
    rows[1] = replace(rows[1], resource_type='shared_file', resource_id=resource_id)
    rows = rehash(rows)
    publisher.step(rows)
    assert monitor.check(publisher.state.load(), rows)['ok']

    reference_time = datetime.now(timezone.utc) + timedelta(seconds=2)
    pending = build_chain(['file.delete.intent', 'file.delete.intent'])
    pending[1] = replace(pending[1], resource_id=pending[0].resource_id)
    pending[0] = replace(pending[0], event_timestamp=reference_time - timedelta(seconds=301))
    pending[1] = replace(pending[1], event_timestamp=reference_time - timedelta(seconds=300))
    pending = rehash(pending)
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'pending-publisher.sqlite3'),
                                    store, key, 'audit-pending')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'pending-monitor.sqlite3'),
                                store, key.public_key(), 'audit-pending', max_age_seconds=3600,
                                orphan_seconds=300)
    publisher.step(pending)
    with pytest.raises(CheckpointUnavailable, match='unmatched'):
        monitor.check(publisher.state.load(), pending, now=reference_time)


def test_dual_publication_retries_partial_write_and_confirms_both_destinations(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    primary, secondary = AddressableStore(), AddressableStore()
    secondary.fail = True
    store = DualCheckpointStore(writers=(primary, secondary), readers=(primary, secondary))
    state = CheckpointState(tmp_path / 'dual-publisher.sqlite3')
    publisher = CheckpointPublisher(state, store, key, 'audit-main')
    rows = build_chain(['file.upload'])

    with pytest.raises(CheckpointUnavailable, match='outage'):
        publisher.step(rows)
    assert state.load()['pending'] is not None
    assert len(primary.objects) == 1 and secondary.objects == {}

    secondary.fail = False
    assert publisher.step(rows)['ok']
    assert primary.objects == secondary.objects
    assert state.load()['pending'] is None


def test_dual_monitor_detects_byte_and_sequence_inventory_divergence(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    primary, secondary = AddressableStore(), AddressableStore()
    store = DualCheckpointStore(writers=(primary, secondary), readers=(primary, secondary))
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'dual-publisher.sqlite3'),
                                    store, key, 'audit-main')
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'dual-monitor.sqlite3'),
                                store, key.public_key(), 'audit-main', max_age_seconds=3600)
    rows = build_chain(['file.upload'])
    publisher.step(rows)
    source = publisher.state.load()
    name = source['last_object']
    assert monitor.check(source, rows)['ok']

    secondary.objects[name] = b'changed signed bytes'
    with pytest.raises(CheckpointUnavailable, match='bytes diverge'):
        monitor.check(source, rows)

    secondary.objects[name] = primary.objects[name]
    fork = checkpoint_name('audit-main', 0, b'divergent object')
    primary.objects[fork] = b'divergent object'
    with pytest.raises(CheckpointUnavailable, match='inventories diverge'):
        monitor.check(source, rows)
