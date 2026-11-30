"""Internal recovery boundaries, not ORM models or alternative wire schemas."""
from dataclasses import dataclass
from typing import Literal, Protocol
from uuid import UUID

from .interfaces import FileResource
from .schemas import OwnerOnlyUploadParts


class UploadDependencyUnavailable(Exception):
    """Outcome may be unknown. Caller must not blindly compensate."""


class UploadReservationConflict(Exception):
    """Operation data or permanent file/revision reservation conflicts."""


class UploadVerificationRejected(Exception):
    """Confirmed cryptographic invalidity, without submitted details."""


@dataclass(frozen=True)
class CanonicalParts:
    manifest: bytes
    encrypted_metadata: bytes


@dataclass(frozen=True)
class UploadIdentity:
    owner_id: UUID
    operation_id: UUID
    file_id: UUID
    fingerprint: str
    revision: int = 1


@dataclass(frozen=True)
class DeletionContext:
    file_id: UUID
    requested_by: UUID
    file_owner: UUID | None
    sharing_mode: str | None
    file_status: str | None
    state: str


@dataclass(frozen=True)
class DeletionLease:
    file_id: UUID
    owner_id: UUID
    state: str
    key_version: int
    token: UUID
    source: str = "owner_only"


@dataclass(frozen=True)
class SharedProvisioningLease:
    file_id: UUID
    token: UUID


@dataclass(frozen=True)
class SharedActivationLease:
    file_id: UUID
    token: UUID


@dataclass(frozen=True)
class UploadRecord:
    identity: UploadIdentity
    status: Literal['pending', 'completed', 'failed'] = 'pending'
    envelope: str | None = None
    file: FileResource | None = None
    error_code: str | None = None

    @property
    def id(self):
        return self.identity.operation_id

    @property
    def owner_id(self):
        return self.identity.owner_id

    @property
    def file_id(self):
        return self.identity.file_id


@dataclass(frozen=True)
class UploadLease:
    record: UploadRecord
    token: UUID


@dataclass(frozen=True)
class ActivationArtifacts:
    canonical_manifest: bytes
    canonical_metadata: bytes
    signature: bytes
    envelope: str


class UploadCrypto(Protocol):
    def canonicalize(self, parts: OwnerOnlyUploadParts) -> CanonicalParts:
        """Real JCS, no key lookup; bind exactly to the supplied validated values."""
        ...

    def verify(self, owner_id: UUID, parts: OwnerOnlyUploadParts, canonical: CanonicalParts) -> None:
        """Verify trusted owner/key versions and signatures; reject invalidity or raise dependency unavailability."""
        ...


class UploadRepository(Protocol):
    """Require owner-scoped persistent reservations, fenced leases and atomic audited activation.
    Exact transactional/retention obligations are in backend/UPLOAD-RECOVERY.md."""
    def lookup(self, owner_id: UUID, operation_id: UUID) -> UploadRecord | None:
        """Read an operation using an owner-scoped persistent query."""
        ...

    def reserve(self, identity: UploadIdentity) -> UploadRecord:
        """Atomically enforce fingerprint, file uniqueness, tombstones, quota and retention."""
        ...

    def acquire(self, identity: UploadIdentity) -> UploadLease | None:
        """Grant a bounded database-clock lease with a new fencing token, or report busy."""
        ...

    def checkpoint_envelope(self, lease: UploadLease, envelope: str) -> None:
        """Persist only the KE-protected wrapper under the current unexpired fence."""
        ...

    def complete(self, lease: UploadLease, artifacts: ActivationArtifacts) -> UploadRecord:
        """Atomically append the unique success audit, persist artifacts and activate/complete."""
        ...

    def fail(self, lease: UploadLease) -> UploadRecord:
        """Atomically record terminal quarantine/failure and required audit under the fence."""
        ...

    def release(self, lease: UploadLease) -> None:
        """Idempotently release only this lease, never a newer worker's token."""
        ...


class ReservedKeyWrapping(Protocol):
    def protect(self, lease: UploadLease, rsa_wrapper: bytes) -> str:
        """Protect the RSA wrapper only under a live fenced reservation; provisioner credentials stay separate."""
        ...


class UploadStorage(Protocol):
    """Uses existing storage adapter errors and bounded conditional writes."""
    def get(self, file_id: UUID) -> bytes: ...
    def put(self, file_id: UUID, ciphertext: bytes) -> None: ...
