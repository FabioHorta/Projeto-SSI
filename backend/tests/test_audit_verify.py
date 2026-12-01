"""Audit verifier: valid chains pass; modification, deletion, truncation, forgery and rewrite are detected."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec

from app.audit_verify import create_checkpoint, verify_chain, verify_checkpoint
from app.auth.audit import GENESIS_HASH, canonical_event_bytes, chain_hash


@dataclass(frozen=True)
class Row:
    id: int
    event_timestamp: datetime
    actor_id: object
    actor_label: str | None
    action: str
    resource_type: str
    resource_id: object
    outcome: str
    event_metadata: dict | None
    ip_address: str | None
    request_id: str | None
    prev_hash: str
    record_hash: str


def build_chain(actions, start_hash=GENESIS_HASH, start_id=1):
    rows, previous = [], start_hash
    base = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    for offset, action in enumerate(actions):
        fields = dict(event_timestamp=base + timedelta(seconds=offset), actor_id=uuid4(), actor_label="anon-7F42",
                      action=action, resource_type="file", resource_id=uuid4(), outcome="SUCCESS",
                      event_metadata={"n": offset}, ip_address=None, request_id=None)
        record = chain_hash(previous, canonical_event_bytes(**fields))
        rows.append(Row(id=start_id + offset, prev_hash=previous, record_hash=record, **fields))
        previous = record
    return rows


ACTIONS = ["file.upload", "file.download", "file.share", "file.delete.intent", "file.delete.completed"]


def test_valid_chain_verifies():
    report = verify_chain(build_chain(ACTIONS))
    assert report.ok and report.records == 5 and report.last_id == 5


def test_modified_record_is_detected():
    rows = build_chain(ACTIONS)
    rows[1] = replace(rows[1], outcome="FAILURE")  # hide a successful download
    report = verify_chain(rows)
    assert not report.ok and report.broken_id == 2 and "modified" in report.problem


def test_deleted_record_is_detected():
    rows = build_chain(ACTIONS)
    del rows[2]
    report = verify_chain(rows)
    assert not report.ok and report.broken_id == 4 and "deleted" in report.problem


def test_reordered_records_are_detected():
    rows = build_chain(ACTIONS)
    rows[1], rows[2] = rows[2], rows[1]  # present the share before the download
    assert not verify_chain(rows).ok


def test_reordered_content_under_original_ids_is_detected():
    rows = build_chain(ACTIONS)
    rows[1], rows[2] = replace(rows[2], id=2), replace(rows[1], id=3)  # swap events, keep the id sequence
    assert not verify_chain(rows).ok


def test_fork_after_anchor_is_detected_by_checkpoint():
    key = ec.generate_private_key(ec.SECP256R1())
    rows = build_chain(ACTIONS)
    checkpoint = create_checkpoint(verify_chain(rows), chain_id="audit-main", sequence=0, private_key=key)
    fork = build_chain(ACTIONS[:3] + ["file.download.denied", "file.delete.completed", "file.upload"])
    assert verify_chain(fork).ok  # an internally consistent fork that is also longer
    assert verify_checkpoint(checkpoint, key.public_key(), fork) is not None


def test_truncated_tail_needs_checkpoint():
    key = ec.generate_private_key(ec.SECP256R1())
    rows = build_chain(ACTIONS)
    checkpoint = create_checkpoint(verify_chain(rows), chain_id="audit-main", sequence=0, private_key=key)
    truncated = rows[:3]
    assert verify_chain(truncated).ok  # the chain alone cannot see a dropped tail
    assert "truncated" in verify_checkpoint(checkpoint, key.public_key(), truncated)


def test_valid_checkpoint_still_contained_after_new_events():
    key = ec.generate_private_key(ec.SECP256R1())
    rows = build_chain(ACTIONS)
    checkpoint = create_checkpoint(verify_chain(rows), chain_id="audit-main", sequence=0, private_key=key)
    later = rows + build_chain(["file.upload"], start_hash=rows[-1].record_hash, start_id=6)
    assert verify_chain(later).ok
    assert verify_checkpoint(checkpoint, key.public_key(), later) is None


def test_forged_checkpoint_is_rejected():
    key, attacker = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    rows = build_chain(ACTIONS)
    forged = create_checkpoint(verify_chain(rows), chain_id="audit-main", sequence=0, private_key=attacker)
    assert "signature" in verify_checkpoint(forged, key.public_key(), rows)


def test_full_rewrite_is_detected_by_checkpoint():
    key = ec.generate_private_key(ec.SECP256R1())
    rows = build_chain(ACTIONS)
    checkpoint = create_checkpoint(verify_chain(rows), chain_id="audit-main", sequence=0, private_key=key)
    rewritten = build_chain(["file.upload", "file.download.denied", "file.share", "x", "y"])
    assert verify_chain(rewritten).ok  # a consistent forged chain passes the chain check alone
    assert "rewritten" in verify_checkpoint(checkpoint, key.public_key(), rewritten)
