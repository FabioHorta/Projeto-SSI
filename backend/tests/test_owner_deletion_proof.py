"""AT-21: real ECDSA proof required again at the destruction boundary."""

from datetime import datetime, timedelta, timezone
import hashlib
from uuid import uuid4

import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from app.files.owner_deletion_proof import verify_owner_deletion_proof


@pytest.fixture
def proof():
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    owner, file_id, key_id = uuid4(), uuid4(), uuid4()
    payload = dict(domain="ssi-delete-request-v1", action="delete", request_id=str(uuid4()),
                   owner_id=str(owner), file_id=str(file_id), signing_key_id=str(key_id),
                   revision=1, file_manifest_sha256=hashlib.sha256(b'{}').hexdigest(),
                   nonce="A" * 43, expires_at=(now + timedelta(minutes=4)).isoformat())
    canonical = rfc8785.dumps(payload)
    r, s = decode_dss_signature(key.sign(canonical, ec.ECDSA(hashes.SHA256())))
    return dict(canonical=canonical, signature=r.to_bytes(32, 'big') + s.to_bytes(32, 'big'),
                owner_id=owner, file_id=file_id, revision=1, manifest=b'{}', accepted_at=now,
                resolve_key=lambda candidate, identifier: key.public_key() if (candidate, identifier) == (owner, key_id) else None)


def test_valid_persisted_proof_is_accepted(proof):
    assert verify_owner_deletion_proof(**proof) is True


@pytest.mark.parametrize('field,value', [
    ('canonical', None), ('signature', None), ('signature', b'x' * 64),
    ('owner_id', uuid4()), ('file_id', uuid4()), ('revision', 2),
    ('manifest', b'{"changed":true}'), ('resolve_key', lambda o, k: None),
])
def test_missing_or_changed_proof_is_refused(proof, field, value):
    proof[field] = value
    assert verify_owner_deletion_proof(**proof) is False


def test_expiry_is_checked_at_acceptance_and_not_at_worker_retry(proof):
    assert verify_owner_deletion_proof(**proof) is True
    proof['accepted_at'] += timedelta(minutes=6)
    assert verify_owner_deletion_proof(**proof) is False

