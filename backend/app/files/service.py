"""Real owner-only service joining persistence, trusted crypto, ciphertext storage and Transit."""

import base64
import hashlib
import json
from datetime import datetime, timedelta
from typing import NamedTuple

import rfc8785
from cryptography.exceptions import InvalidSignature
from app.auth.key_registry import verify_raw_signature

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
    SignedOwnerDeletion,
    _decode_canonical_base64url,
)
from .upload_coordinator import UploadCoordinator
from .upload_ports import (
    CanonicalParts, UploadDependencyUnavailable, UploadReservationConflict, UploadVerificationRejected,
)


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

    def request_deletion(self, owner_id, file_id, signed: SignedOwnerDeletion):
        """Verify the owner's short-lived JCS signature before recording deletion intent."""
        request = signed.signed_request
        file = self.repository.get_file(owner_id, file_id)
        if file is None or file.status != "ACTIVE" or file.sharing_mode != "owner_only":
            from .permissions import ResourceNotAccessible
            raise ResourceNotAccessible
        manifest_bytes = file.canonical_manifest
        if isinstance(manifest_bytes, str):
            manifest_bytes = manifest_bytes.encode("utf-8")
        if not isinstance(manifest_bytes, bytes):
            raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE)
        if (request.file_id != file_id or request.owner_id != owner_id
                or request.revision != file.revision
                or hashlib.sha256(manifest_bytes).hexdigest()
                != request.file_manifest_sha256):
            raise FileServiceError(ErrorCode.REQUEST_FORBIDDEN)
        now = self.repository.database_now()
        expiry = datetime.fromisoformat(request.expires_at)
        if expiry <= now or expiry > now + timedelta(minutes=5):
            raise FileServiceError(ErrorCode.INVALID_REQUEST)
        try:
            canonical = rfc8785.dumps(request.model_dump(mode="json"))
            public_key = self.crypto.key_resolver(owner_id, request.signing_key_id, "ecdsa-signing")
            if public_key is None:
                raise FileServiceError(ErrorCode.REQUEST_FORBIDDEN)
            verify_raw_signature(
                public_key,
                _decode_canonical_base64url(signed.signature, decoded_length=64),
                canonical,
            )
        except UploadDependencyUnavailable:
            raise
        except FileServiceError:
            raise
        except (InvalidSignature, ValueError, TypeError):
            raise FileServiceError(ErrorCode.REQUEST_FORBIDDEN) from None
        try:
            return self.repository.request_owner_deletion(
                owner_id,
                file_id,
                authorization={
                    "request_id": str(request.request_id),
                    "signing_key_id": str(request.signing_key_id),
                    "file_manifest_sha256": request.file_manifest_sha256,
                },
                request_expires_at=expiry,
                canonical_authorization=canonical,
                authorization_signature=_decode_canonical_base64url(signed.signature, decoded_length=64),
            )
        except UploadReservationConflict:
            raise FileServiceError(ErrorCode.INVALID_REQUEST) from None
        except UploadDependencyUnavailable:
            raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None

    def _release(self, owner_id, resource, *, with_content):
        """Re-read access, verify every released artifact against the signed manifest, re-check access.
        Metadata reads never fetch ciphertext; its digest is verified whenever content is released."""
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
