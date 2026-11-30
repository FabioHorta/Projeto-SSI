"""OpenBao Transit (per-file KE) protection for multi-recipient envelopes.

Direct sharing stores one RSA-OAEP wrapper of the file DEK per recipient; threshold sharing stores
one RSA-OAEP-encrypted Shamir share per participant and no full-DEK wrapper. Both are 384-byte RSA
ciphertexts produced in the browser. Before persistence each one is Transit-encrypted under the
file's own KE, bound (AES-GCM associated data) to the file, the participant and the share index, so
an envelope cannot be unwrapped as another participant's or another file's. Destroying the KE
(cryptographic deletion) makes every envelope of the file unrecoverable at once.

This module performs no authorisation: callers check membership/policy before unwrapping.
"""

from dataclasses import dataclass
from uuid import UUID

from app.kms import RSA_WRAPPER_BYTES
from .upload_ports import UploadDependencyUnavailable

MAX_PARTICIPANTS = 10
CONTEXT_DOMAIN = "ssi-envelope-v1"


@dataclass(frozen=True)
class RecipientEnvelope:
    """One participant's RSA-encrypted DEK wrapper (direct) or share (threshold, with its index)."""

    participant_id: UUID
    rsa_ciphertext: bytes
    share_index: int | None = None


def envelope_context(file_id: UUID, participant_id: UUID, share_index: int | None) -> bytes:
    """Associated data binding a Transit envelope to its file, participant and share position."""
    if not isinstance(file_id, UUID) or not isinstance(participant_id, UUID):
        raise ValueError("UUID file and participant identifiers are required.")
    index = "direct" if share_index is None else f"share-{share_index}"
    return f"{CONTEXT_DOMAIN}|{file_id}|{participant_id}|{index}".encode("ascii")


def validate_envelopes(envelopes) -> list[RecipientEnvelope]:
    """Require 1-10 distinct participants, 384-byte RSA ciphertexts and one consistent mode.

    Direct: every share_index is None. Threshold: indices are distinct integers in 1..n.
    """
    items = list(envelopes)
    if not 1 <= len(items) <= MAX_PARTICIPANTS or not all(isinstance(e, RecipientEnvelope) for e in items):
        raise ValueError("Between 1 and 10 recipient envelopes are required.")
    if len({e.participant_id for e in items}) != len(items):
        raise ValueError("Each participant may hold only one envelope.")
    for envelope in items:
        if not isinstance(envelope.participant_id, UUID):
            raise ValueError("UUID participant identifiers are required.")
        if not isinstance(envelope.rsa_ciphertext, bytes) or len(envelope.rsa_ciphertext) != RSA_WRAPPER_BYTES:
            raise ValueError("Each envelope must be a 384-byte RSA-OAEP ciphertext.")
    indices = [e.share_index for e in items]
    if all(i is None for i in indices):
        return items
    if (
        any(type(i) is not int for i in indices)
        or len(set(indices)) != len(indices)
        or not all(1 <= i <= len(items) for i in indices)
    ):
        raise ValueError("Threshold envelopes need distinct share indices 1..n; direct envelopes need none.")
    return items


class EnvelopeProtection:
    """Wrap a file's envelopes under its existing KE while the upload reservation is live."""

    def __init__(self, *, repository, kms):
        self.repository, self.kms = repository, kms

    def protect(self, lease, envelopes, *, assert_live=None) -> dict[UUID, str]:
        """Return participant-bound Transit envelopes, optionally fenced by a live file lease."""
        items = validate_envelopes(envelopes)
        if isinstance(lease, UUID):
            file_id = lease
            guard = assert_live
        elif hasattr(lease, "record"):
            file_id = lease.record.identity.file_id

            def guard():
                self.repository.assert_live(lease)
        else:
            file_id = lease.file_id

            def guard():
                self.repository.assert_shared_activation_live(lease)
        if guard is not None:
            guard()
        protected = {
            e.participant_id: self.kms.wrap(
                file_id, e.rsa_ciphertext, envelope_context(file_id, e.participant_id, e.share_index)
            )
            for e in items
        }
        if guard is not None:
            guard()
        return protected

    def protect_one(self, file_id: UUID, envelope: RecipientEnvelope) -> str:
        """Protect a single envelope already bound to its participant and share index.

        Used when one participant forwards their share during a collective approval: the set rules
        of validate_envelopes (indices 1..n) do not apply to one member of an existing distribution.
        """
        if not isinstance(envelope.participant_id, UUID):
            raise ValueError("A UUID participant identifier is required.")
        if not isinstance(envelope.rsa_ciphertext, bytes) or len(envelope.rsa_ciphertext) != RSA_WRAPPER_BYTES:
            raise ValueError("The envelope must be a 384-byte RSA-OAEP ciphertext.")
        if envelope.share_index is not None and (type(envelope.share_index) is not int
                                                 or not 1 <= envelope.share_index <= MAX_PARTICIPANTS):
            raise ValueError("A share index must be between 1 and the participant limit.")
        return self.kms.wrap(file_id, envelope.rsa_ciphertext,
                             envelope_context(file_id, envelope.participant_id, envelope.share_index))

    def unwrap(self, file_id: UUID, participant_id: UUID, share_index: int | None, protected: str) -> bytes:
        """Remove the KE layer of one participant's envelope; the result is still RSA-encrypted."""
        value = self.kms.unwrap(file_id, protected, envelope_context(file_id, participant_id, share_index))
        if not isinstance(value, bytes) or len(value) != RSA_WRAPPER_BYTES:
            raise UploadDependencyUnavailable()
        return value
