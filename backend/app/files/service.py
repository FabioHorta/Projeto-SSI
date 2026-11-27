"""Real owner-only service joining persistence, trusted crypto, ciphertext storage and Transit."""

import base64
import json

from app.kms import KmsUnavailable
from app.storage import StorageUnavailable, StoredObjectMissing
from .interfaces import FileServiceError
from .permissions import require_file_read
from .schemas import ErrorCode, FileMetadataResponse, OwnerOnlyUploadParts
from .upload_coordinator import UploadCoordinator
from .upload_ports import UploadDependencyUnavailable, UploadVerificationRejected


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

    def list_files(self, owner_id):
        return self.repository.list_files(owner_id)

    def get_file(self, owner_id, file_id):
        return self.repository.get_file(owner_id, file_id)

    def get_operation(self, owner_id, operation_id):
        return self.repository.lookup(owner_id, operation_id)

    def _bundle(self, owner_id, resource):
        """Re-read current access, verify all protected bytes, then audit authorisation before release."""
        current = require_file_read(self.repository.get_file(owner_id, resource.id), owner_id)
        try:
            content = self.storage.get(current.id)
            if not isinstance(content, bytes):
                raise UploadDependencyUnavailable()
            wrapper = self.kms.unwrap(current.id, current.protected_envelope)
            parts = OwnerOnlyUploadParts(
                content=content,
                encrypted_metadata=json.loads(current.canonical_metadata),
                manifest=json.loads(current.canonical_manifest),
                signature=_encode(current.signature),
                wrapped_key=_encode(wrapper),
            )
            canonical = self.crypto.canonicalize(parts)
            if (
                canonical.manifest != current.canonical_manifest
                or canonical.encrypted_metadata != current.canonical_metadata
            ):
                raise UploadVerificationRejected()
            if parts.manifest.file_id != current.id or parts.manifest.revision != current.revision:
                raise UploadVerificationRejected()
            self.crypto.verify(owner_id, parts, canonical)
            require_file_read(self.repository.get_file(owner_id, resource.id), owner_id)
            return current, parts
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
        current, parts = self._bundle(owner_id, resource)
        self.read_audit(owner_id, current.id, "file.metadata.authorized")
        return FileMetadataResponse(
            encrypted_metadata=parts.encrypted_metadata,
            manifest=parts.manifest,
            signature=parts.signature,
            wrapped_key=parts.wrapped_key,
        )

    def get_content(self, owner_id, resource):
        current, parts = self._bundle(owner_id, resource)
        self.read_audit(owner_id, current.id, "file.content.authorized")
        return parts.content
