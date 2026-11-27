"""Failure-driven recovery tests; fakes do not establish real durability/crypto."""
import hashlib
from dataclasses import replace
import threading
from uuid import uuid4

import pytest

from app.files.upload_coordinator import UploadCoordinator, upload_fingerprint
from app.files.upload_ports import CanonicalParts
from app.files.interfaces import FileServiceError
from app.files.schemas import ErrorCode
from upload_fakes import parts, FakeCrypto, FakeRepository, FakeStorage, FakeWrapping


@pytest.fixture
def scenario():
    repo, crypto, storage = FakeRepository(), FakeCrypto(), FakeStorage()
    wrap = FakeWrapping(repo)
    coordinator = UploadCoordinator(repository=repo, crypto=crypto, wrapping=wrap, storage=storage)
    payload = parts()
    return coordinator, repo, crypto, storage, wrap, payload, payload.manifest.owner_id, uuid4()


def test_identical_completed_retry_has_one_object_one_event_one_wrap(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    assert c.upload(owner, op, p).file.id == p.manifest.file_id
    crypto.unavailable = True  # Cached terminal result needs no new trusted-key lookup.
    assert c.upload(owner, op, p).file.id == p.manifest.file_id
    assert storage.puts == wrap.calls == crypto.calls == 1
    assert len(repo.audit.events) == 1
    assert repo.completions == 1


def test_changed_valid_data_conflicts_and_new_operation_cannot_reuse_file(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    c.upload(owner, op, p)
    changed = p.model_copy(deep=True)
    changed.content = b'y' * 16
    changed.manifest.content_sha256 = hashlib.sha256(changed.content).hexdigest()
    for key, payload in ((op, changed), (uuid4(), p)):
        with pytest.raises(FileServiceError) as error:
            c.upload(owner, key, payload)
        assert error.value.code == ErrorCode.UPLOAD_CONFLICT
    assert storage.puts == wrap.calls == 1


def test_owner_mismatch_has_no_side_effects(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    with pytest.raises(FileServiceError) as error:
        c.upload(uuid4(), op, p)
    assert error.value.code == ErrorCode.REQUEST_FORBIDDEN
    assert not repo.rows and crypto.calls == wrap.calls == storage.puts == 0


@pytest.mark.parametrize('failure', ['hash', 'signature', 'crypto_unavailable'])
def test_invalid_or_unverifiable_input_never_reaches_wrapping(scenario, failure):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    if failure == 'hash':
        p.manifest.content_sha256 = '0' * 64
    crypto.reject = failure == 'signature'
    crypto.unavailable = failure == 'crypto_unavailable'
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == (ErrorCode.SERVICE_UNAVAILABLE if failure == 'crypto_unavailable' else ErrorCode.INVALID_UPLOAD)
    assert not repo.rows and wrap.calls == storage.puts == 0


def test_put_response_lost_recovers_without_overwrite(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    storage.put_lost = True
    assert c.upload(owner, op, p).file is None
    assert repo.lookup(owner, op).status == 'pending'
    assert not repo.audit.events
    assert c.upload(owner, op, p).file.id == p.manifest.file_id
    assert storage.puts == wrap.calls == 1
    assert len(repo.audit.events) == 1


@pytest.mark.parametrize('stage', ['kms', 'storage', 'checkpoint', 'audit'])
def test_dependency_failures_remain_pending_then_recover(scenario, stage):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    wrap.unavailable = stage == 'kms'
    storage.unavailable = stage == 'storage'
    repo.checkpoint_unknown = stage == 'checkpoint'
    repo.audit.unavailable = stage == 'audit'
    assert c.upload(owner, op, p).file is None
    assert repo.lookup(owner, op).status == 'pending'
    assert not repo.audit.events
    wrap.unavailable = storage.unavailable = repo.audit.unavailable = False
    assert c.upload(owner, op, p).file is not None
    assert len(repo.audit.events) == 1
    if stage == 'checkpoint':
        assert wrap.calls == 1


def test_unknown_activation_commit_replays_cached_result_once(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    repo.commit_unknown = True
    assert c.upload(owner, op, p).file is None
    assert c.upload(owner, op, p).file is not None
    assert len(repo.audit.events) == 1
    assert wrap.calls == storage.puts == 1
    assert repo.completions == 1


def test_unknown_reservation_returns_503_not_unconfirmed_202(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    repo.reserve_unknown = True
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == ErrorCode.SERVICE_UNAVAILABLE
    assert wrap.calls == 0
    assert c.upload(owner, op, p).file is not None


def test_existing_different_ciphertext_terminal_failure_never_deletes(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    storage.data[p.manifest.file_id] = b'other ciphertext'
    for attempt in range(2):
        with pytest.raises(FileServiceError) as error:
            c.upload(owner, op, p)
        assert error.value.code == ErrorCode.UPLOAD_FAILED
    assert repo.lookup(owner, op).status == 'failed'
    assert storage.data[p.manifest.file_id] == b'other ciphertext'
    assert storage.puts == 0 and wrap.calls == 1


def test_tombstone_blocks_before_key_protection(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    repo.tombstones.add(p.manifest.file_id)
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == ErrorCode.UPLOAD_CONFLICT
    assert wrap.calls == storage.puts == 0


def test_concurrent_identical_attempt_is_pending_without_second_wrap(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    entered, proceed = threading.Event(), threading.Event()
    results = []
    def pause():
        entered.set()
        assert proceed.wait(3)
    wrap.hook = pause
    thread = threading.Thread(target=lambda: results.append(c.upload(owner, op, p)))
    thread.start()
    try:
        assert entered.wait(3)
        assert c.upload(owner, op, p).file is None
    finally:
        proceed.set()
        thread.join(3)
    assert len(results) == 1 and results[0].file is not None
    assert wrap.calls == storage.puts == len(repo.audit.events) == 1


def test_stale_fence_cannot_checkpoint_activate_or_release_newer_lease(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    new_token = uuid4()
    wrap.hook = lambda: repo.tokens.__setitem__((owner, op), new_token)
    assert c.upload(owner, op, p).file is None
    assert repo.tokens[(owner, op)] == new_token
    assert repo.lookup(owner, op).status == 'pending'
    assert not repo.audit.events and storage.puts == 0


def test_conditional_put_conflict_is_reconciled_on_next_retry(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    storage.put_race = True
    assert c.upload(owner, op, p).file is None
    assert c.upload(owner, op, p).file is not None
    assert storage.puts == 1


def test_fingerprint_is_stable_and_includes_signature_and_binary_parts():
    payload, crypto = parts(), FakeCrypto()
    canonical = crypto.canonicalize(payload)
    first = upload_fingerprint(payload, canonical)
    assert first == upload_fingerprint(payload.model_copy(deep=True), canonical)
    payload.signature = 'AQ' + 'A' * 84
    assert first != upload_fingerprint(payload, canonical)


def test_changed_structurally_valid_retry_conflicts_before_digest_validation(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    c.upload(owner, op, p)
    changed = p.model_copy(deep=True)
    changed.content = b'y' * 16  # Deliberately retains the old manifest digest.
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, changed)
    assert error.value.code == ErrorCode.UPLOAD_CONFLICT
    assert repo.completions == wrap.calls == storage.puts == 1


def test_operation_and_success_audit_identity_are_owner_scoped(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    assert c.upload(owner, op, p).file is not None
    other = p.model_copy(deep=True)
    other.manifest.owner_id, other.manifest.file_id = uuid4(), uuid4()
    assert c.upload(other.manifest.owner_id, op, other).file.owner_id == other.manifest.owner_id
    assert repo.lookup(owner, op).file_id == p.manifest.file_id
    assert len(repo.audit.events) == 2


def test_crypto_dependency_must_not_mutate_the_prepared_payload(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    def mutating_verifier(owner, payload, canonical):
        payload.content = b'modified after digest verification'
    crypto.verify = mutating_verifier
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == ErrorCode.SERVICE_UNAVAILABLE
    assert not repo.rows and wrap.calls == storage.puts == 0


def test_wrong_canonical_payload_or_owner_scoped_repository_result_fails_closed(scenario):
    c, repo, crypto, storage, wrap, p, owner, op = scenario
    normal_canonical = crypto.canonicalize
    crypto.canonicalize = lambda parts: CanonicalParts(b'{}', normal_canonical(parts).encrypted_metadata)
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == ErrorCode.SERVICE_UNAVAILABLE
    assert not repo.rows
    crypto.canonicalize = normal_canonical
    c.upload(owner, op, p)
    original = repo.lookup(owner, op)
    repo.rows[(owner, op)] = replace(original, identity=replace(original.identity, owner_id=uuid4()))
    with pytest.raises(FileServiceError) as error:
        c.upload(owner, op, p)
    assert error.value.code == ErrorCode.SERVICE_UNAVAILABLE
    assert repo.completions == 1
