"""Real owner-only service joining persistence, trusted crypto, ciphertext storage and Transit."""

import base64
import json
from typing import NamedTuple

from app.kms import KmsUnavailable
from app.storage import StorageUnavailable, StoredObjectMissing
from .interfaces import FileServiceError
from .permissions import require_file_read
from .schemas import (
    CONTENT_MAX_BYTES,
    CONTENT_MIN_BYTES,
    EncryptedMetadataEnvelope,
    ErrorCode,
    FileMetadataResponse,
    OwnerOnlyManifest,
)
from .upload_coordinator import UploadCoordinator
from .upload_ports import CanonicalParts, UploadDependencyUnavailable, UploadVerificationRejected


class OwnerFileRelease(NamedTuple):
    manifest: OwnerOnlyManifest
    encrypted_metadata: EncryptedMetadataEnvelope
    signature: str
    wrapped_key: str
    content: bytes | None


class ExistingKeyWrapping:
    """Protect under a live reservation using existing KE only; never provision or recreate keys."""

    def __init__(self, repository, kms):
        self.repository, self.kms = repository, kms

    def protect(self, lease, rsa_wrapper):
        self.repository.assert_live(lease)
        envelope = self.kms.wrap(lease.record.file_id, rsa_wrapper)
        self.repository.assert_live(lease)
        return envelope


def _encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class OwnerFileService:
    def __init__(self, *, repository, crypto, storage, kms, read_audit):
        if any(value is None for value in (repository, crypto, storage, kms)) or not callable(read_audit):
            raise ValueError("Real persistence, crypto, storage, KMS and read audit are mandatory.")
        self.repository, self.crypto, self.storage = repository, crypto, storage
        self.kms, self.read_audit = kms, read_audit
        self.coordinator = UploadCoordinator(
            repository=repository, crypto=crypto, storage=storage, wrapping=ExistingKeyWrapping(repository, kms)
        )

    def upload(self, owner_id, operation_id, parts):
        return self.coordinator.upload(owner_id, operation_id, parts)

    def list_files(self, owner_id, *, after=None, limit):
        return self.repository.list_files(owner_id, after=after, limit=limit)

    def get_file(self, owner_id, file_id):
        return self.repository.get_file(owner_id, file_id)

    def get_operation(self, owner_id, operation_id):
        return self.repository.lookup(owner_id, operation_id)

    def _release(self, owner_id, resource, *, with_content):
        """Re-read access, verify every artifact being released against the signed manifest, re-check access.

        Metadata reads never fetch ciphertext: its digest is verified whenever content is released.
        """
        current = require_file_read(self.repository.get_file(owner_id, resource.id), owner_id)
        try:
            manifest = OwnerOnlyManifest.model_validate(json.loads(current.canonical_manifest))
            metadata = EncryptedMetadataEnvelope.model_validate(json.loads(current.canonical_metadata))
            canonical = self.crypto.canonical_pair(manifest, metadata)
            if (
                canonical != CanonicalParts(current.canonical_manifest, current.canonical_metadata)
                or manifest.file_id != current.id
                or manifest.revision != current.revision
            ):
                raise UploadVerificationRejected()
            content = None
            if with_content:
                content = self.storage.get(current.id)
                if not isinstance(content, bytes) or not CONTENT_MIN_BYTES <= len(content) <= CONTENT_MAX_BYTES:
                    raise UploadDependencyUnavailable()
            wrapper = self.kms.unwrap(current.id, current.protected_envelope)
            signature = _encode(current.signature)
            self.crypto.verify_signed(owner_id, manifest, canonical, signature, wrapper, content=content)
            require_file_read(self.repository.get_file(owner_id, resource.id), owner_id)
            return current, OwnerFileRelease(manifest, metadata, signature, _encode(wrapper), content)
        except (
            KmsUnavailable,
            StorageUnavailable,
            StoredObjectMissing,
            UploadDependencyUnavailable,
            UploadVerificationRejected,
            ValueError,
            TypeError,
        ):
            raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None

    def get_metadata(self, owner_id, resource):
        current, release = self._release(owner_id, resource, with_content=False)
        self.read_audit(owner_id, current.id, "file.metadata.authorized")
        return FileMetadataResponse(
            encrypted_metadata=release.encrypted_metadata,
            manifest=release.manifest,
            signature=release.signature,
            wrapped_key=release.wrapped_key,
        )

    def get_content(self, owner_id, resource):
        current, release = self._release(owner_id, resource, with_content=True)
        self.read_audit(owner_id, current.id, "file.content.authorized")
        return release.content
