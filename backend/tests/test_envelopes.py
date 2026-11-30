"""Multi-recipient Transit envelope protection with a KMS double that enforces AES-GCM associated data."""

import base64
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.files.envelopes import EnvelopeProtection, RecipientEnvelope, envelope_context, validate_envelopes
from app.files.upload_ports import UploadDependencyUnavailable
from app.kms import KmsUnavailable


class AadKms:
    """Like Transit aes256-gcm96 per file: decrypt fails unless file and associated data match."""

    def __init__(self):
        self.keys, self.calls = {}, []

    def _key(self, file_id):
        return self.keys.setdefault(file_id, AESGCM.generate_key(bit_length=256))

    def wrap(self, file_id, value, associated_data=None):
        self.calls.append("wrap")
        nonce = os.urandom(12)
        sealed = AESGCM(self._key(file_id)).encrypt(nonce, value, associated_data)
        return "vault:v1:" + base64.b64encode(nonce + sealed).decode()

    def unwrap(self, file_id, envelope, associated_data=None):
        raw = base64.b64decode(envelope.split(":")[2])
        try:
            return AESGCM(self._key(file_id)).decrypt(raw[:12], raw[12:], associated_data)
        except InvalidTag:
            raise KmsUnavailable() from None


class LeaseRepo:
    def __init__(self, live=True):
        self.live, self.checks = live, 0

    def assert_live(self, lease):
        self.checks += 1
        if not self.live:
            raise UploadDependencyUnavailable()

    def assert_shared_activation_live(self, lease):
        self.assert_live(lease)


def lease(file_id):
    return SimpleNamespace(record=SimpleNamespace(identity=SimpleNamespace(file_id=file_id)))


def env(index=None):
    return RecipientEnvelope(uuid4(), os.urandom(384), index)


def test_threshold_envelopes_are_protected_per_participant_and_unwrap_only_in_their_own_context():
    file_id, kms, repo = uuid4(), AadKms(), LeaseRepo()
    shares = [env(i) for i in (1, 2, 3, 4, 5)]
    protection = EnvelopeProtection(repository=repo, kms=kms)
    protected = protection.protect(lease(file_id), shares)
    assert set(protected) == {s.participant_id for s in shares} and repo.checks == 2
    for share in shares:
        assert protection.unwrap(file_id, share.participant_id, share.share_index,
                                 protected[share.participant_id]) == share.rsa_ciphertext
    a, b = shares[0], shares[1]
    with pytest.raises(KmsUnavailable):  # A's envelope presented as B's
        protection.unwrap(file_id, b.participant_id, b.share_index, protected[a.participant_id])
    with pytest.raises(KmsUnavailable):  # right participant, wrong share position
        protection.unwrap(file_id, a.participant_id, b.share_index, protected[a.participant_id])
    with pytest.raises(KmsUnavailable):  # same envelope under another file's KE
        protection.unwrap(uuid4(), a.participant_id, a.share_index, protected[a.participant_id])


def test_direct_envelopes_round_trip():
    file_id, kms = uuid4(), AadKms()
    recipients = [env(), env()]
    protection = EnvelopeProtection(repository=LeaseRepo(), kms=kms)
    protected = protection.protect(lease(file_id), recipients)
    for r in recipients:
        assert protection.unwrap(file_id, r.participant_id, None, protected[r.participant_id]) == r.rsa_ciphertext


def test_shared_activation_protection_uses_the_same_participant_bound_context():
    file_id, participant, kms, repo = uuid4(), uuid4(), AadKms(), LeaseRepo()
    protection = EnvelopeProtection(repository=repo, kms=kms)
    envelope = RecipientEnvelope(participant, os.urandom(384), share_index=1)
    lease = SimpleNamespace(file_id=file_id, token=uuid4())
    protected = protection.protect(lease, [envelope])
    assert repo.checks == 2
    assert protection.unwrap(file_id, participant, 1, protected[participant]) == envelope.rsa_ciphertext
    with pytest.raises(KmsUnavailable):
        protection.unwrap(file_id, uuid4(), 1, protected[participant])


def test_expired_reservation_returns_nothing():
    kms, repo = AadKms(), LeaseRepo(live=False)
    with pytest.raises(UploadDependencyUnavailable):
        EnvelopeProtection(repository=repo, kms=kms).protect(lease(uuid4()), [env()])
    assert kms.calls == []


@pytest.mark.parametrize("build", [
    lambda: [],
    lambda: [env() for _ in range(11)],
    lambda: [env(1), env(None)],
    lambda: [env(1), env(1)],
    lambda: [env(1), env(3)],
    lambda: [env(0), env(1)],
    lambda: [RecipientEnvelope(uuid4(), os.urandom(383))],
    lambda: [RecipientEnvelope("not-a-uuid", os.urandom(384))],
])
def test_invalid_envelope_sets_are_rejected_before_kms(build):
    with pytest.raises(ValueError):
        validate_envelopes(build())


def test_duplicate_participant_rejected_and_context_is_distinct_per_field():
    shared = uuid4()
    with pytest.raises(ValueError):
        validate_envelopes([RecipientEnvelope(shared, os.urandom(384)), RecipientEnvelope(shared, os.urandom(384))])
    f, p = uuid4(), uuid4()
    contexts = {envelope_context(f, p, None), envelope_context(f, p, 1), envelope_context(f, uuid4(), 1),
                envelope_context(uuid4(), p, 1)}
    assert len(contexts) == 4


def test_one_forwarded_share_keeps_its_own_index():
    """A participant with share 3 forwards only that share during a collective approval."""
    file_id, participant, kms = uuid4(), uuid4(), AadKms()
    protection = EnvelopeProtection(repository=LeaseRepo(), kms=kms)
    envelope = RecipientEnvelope(participant, os.urandom(384), share_index=3)
    protected = protection.protect_one(file_id, envelope)
    assert protection.unwrap(file_id, participant, 3, protected) == envelope.rsa_ciphertext
    with pytest.raises(KmsUnavailable):
        protection.unwrap(file_id, participant, 2, protected)
    with pytest.raises(KmsUnavailable):
        protection.unwrap(file_id, uuid4(), 3, protected)
    with pytest.raises(ValueError):
        protection.protect_one(file_id, RecipientEnvelope(participant, os.urandom(10), share_index=3))
