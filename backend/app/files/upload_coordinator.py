"""Coordinate retries through explicit ports; never auto-delete or bypass audited activation."""
import base64
import hashlib
import hmac
import json
from uuid import UUID

from pydantic import ValidationError

from app.kms import KmsUnavailable, _ciphertext
from app.storage import StorageConflict, StorageUnavailable, StoredObjectMissing
from .interfaces import FileServiceError, UploadResult
from .schemas import (OwnerOnlyUploadParts, ErrorCode, MANIFEST_MAX_BYTES,
                      ENCRYPTED_METADATA_MAX_BYTES)
from .upload_ports import (CanonicalParts, UploadIdentity, UploadRecord, UploadLease,
    ActivationArtifacts, UploadDependencyUnavailable, UploadReservationConflict,
    UploadVerificationRejected, UploadRepository, UploadCrypto, ReservedKeyWrapping, UploadStorage)


def _binary(value):
    """Decode canonical Base64url fields already validated by the shared schema."""
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)


def upload_fingerprint(parts: OwnerOnlyUploadParts, canonical: CanonicalParts) -> str:
    """Versioned internal fingerprint, not the browser signature/JCS algorithm."""
    digest = hashlib.sha256(b'perdeu-se-na-cloud/upload-fingerprint/v1\x00')
    for item in (canonical.manifest, canonical.encrypted_metadata, parts.content,
                 _binary(parts.signature), _binary(parts.wrapped_key)):
        digest.update(len(item).to_bytes(8, 'big'))
        digest.update(item)
    return digest.hexdigest()


def _unique(pairs):
    """Reject duplicate fields while checking canonical payload bindings."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate canonical field.')
        result[key] = value
    return result


def _canonical_binding(canonical, parts):
    """Bind verifier-provided JCS bytes to the exact validated manifest and metadata values."""
    if not isinstance(canonical, CanonicalParts):
        raise UploadDependencyUnavailable()
    for raw, expected, bound in (
        (canonical.manifest, parts.manifest.model_dump(mode='json'), MANIFEST_MAX_BYTES),
        (canonical.encrypted_metadata, parts.encrypted_metadata.model_dump(mode='json'), ENCRYPTED_METADATA_MAX_BYTES),
    ):
        if not isinstance(raw, bytes) or not 0 < len(raw) <= bound:
            raise UploadDependencyUnavailable()
        try:
            parsed = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        except (ValueError, UnicodeError):
            raise UploadDependencyUnavailable() from None
        if (not isinstance(parsed, dict) or parsed != expected
                or any(type(parsed[key]) is not type(value) for key, value in expected.items())):
            raise UploadDependencyUnavailable()


class UploadCoordinator:
    """Coordinate upload only through mandatory ports; full service binding remains an integration task.
    Persistence, fencing and audit requirements are in backend/UPLOAD-RECOVERY.md."""

    def __init__(self, *, repository: UploadRepository, crypto: UploadCrypto,
                 wrapping: ReservedKeyWrapping, storage: UploadStorage):
        if any(value is None for value in (repository, crypto, wrapping, storage)):
            raise ValueError('All upload ports are mandatory.')
        self.repository, self.crypto = repository, crypto
        self.wrapping, self.storage = wrapping, storage

    @staticmethod
    def _record(record, identity):
        """Check repository ownership/operation identity and reject fingerprint or file conflicts."""
        if (not isinstance(record, UploadRecord)
                or record.owner_id != identity.owner_id or record.id != identity.operation_id):
            raise UploadDependencyUnavailable()
        if record.identity != identity:
            raise UploadReservationConflict()
        return record

    @staticmethod
    def _result(record):
        """Return success only for an active owner-only file; preserve pending and terminal failures."""
        if record.status == 'pending':
            if record.file is not None or record.error_code is not None:
                raise UploadDependencyUnavailable()
            return UploadResult()
        if record.status == 'failed':
            if record.file is not None or record.error_code != ErrorCode.UPLOAD_FAILED.value:
                raise UploadDependencyUnavailable()
            raise FileServiceError(ErrorCode.UPLOAD_FAILED)
        if record.status != 'completed' or record.file is None or record.error_code is not None:
            raise UploadDependencyUnavailable()
        file = record.file
        if (file.id != record.file_id or file.owner_id != record.owner_id
                or type(file.revision) is not int or file.revision != 1
                or file.sharing_mode != 'owner_only'
                or getattr(file.status, 'value', file.status) != 'ACTIVE'):
            raise UploadDependencyUnavailable()
        try:
            _ciphertext(record.envelope)
        except ValueError:
            raise UploadDependencyUnavailable() from None
        return UploadResult(file=file)

    def upload(self, owner_id: UUID, operation_id: UUID, parts: OwnerOnlyUploadParts) -> UploadResult:
        """Run the upload workflow and translate failures into fixed service error codes."""
        try:
            return self._upload(owner_id, operation_id, parts)
        except UploadReservationConflict:
            raise FileServiceError(ErrorCode.UPLOAD_CONFLICT) from None
        except UploadVerificationRejected:
            raise FileServiceError(ErrorCode.INVALID_UPLOAD) from None
        except FileServiceError:
            raise
        except Exception:
            # Programmer/dependency diagnostics must not cross the service API.
            raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None

    def _upload(self, owner, operation, parts):
        """Validate and fingerprint a snapshot, reuse terminal results, then reserve new verified work."""
        if not isinstance(owner, UUID):
            raise FileServiceError(ErrorCode.AUTH_REQUIRED)
        if not isinstance(operation, UUID):
            raise FileServiceError(ErrorCode.INVALID_UPLOAD)
        try:
        # Copy parsed input so caller mutations do not affect this attempt.
            snapshot = OwnerOnlyUploadParts.model_validate(parts.model_dump())
        except (AttributeError, ValidationError):
            raise FileServiceError(ErrorCode.INVALID_UPLOAD) from None
        if snapshot.manifest.owner_id != owner:
            raise FileServiceError(ErrorCode.REQUEST_FORBIDDEN)
        canonical = self.crypto.canonicalize(snapshot)
        _canonical_binding(canonical, snapshot)
        raw_wrapper = _binary(snapshot.wrapped_key)
        identity = UploadIdentity(owner, operation, snapshot.manifest.file_id,
                                  upload_fingerprint(snapshot, canonical))
        existing = self.repository.lookup(owner, operation)
        if existing is not None:
            existing = self._record(existing, identity)
            result = self._result(existing)
            if existing.status != 'pending':
                return result
        # Once schema/canonical inputs are valid, changed data on a known key
        # conflicts before digest/signature verification. New invalid uploads fail 422.
        for raw, expected in ((snapshot.content, snapshot.manifest.content_sha256),
                              (canonical.encrypted_metadata, snapshot.manifest.metadata_sha256),
                              (raw_wrapper, snapshot.manifest.wrapped_key_sha256)):
            if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected):
                raise UploadVerificationRejected()
        try:
            self.crypto.verify(owner, snapshot, canonical)
        except UploadDependencyUnavailable:
            if existing is not None:
                return UploadResult()
            raise
        # Detect accidental mutation by an injected verifier before reservation.
        _canonical_binding(canonical, snapshot)
        if not hmac.compare_digest(upload_fingerprint(snapshot, canonical), identity.fingerprint):
            raise UploadDependencyUnavailable()
        # No storage/KMS effect before confirmed atomic reservation.
        record = self._record(self.repository.reserve(identity), identity)
        result = self._result(record)
        if record.status != 'pending':
            return result
        return self._drive(identity, snapshot, canonical, raw_wrapper)

    def _drive(self, identity, parts, canonical, raw_wrapper):
        """Process a fenced reservation, reconcile storage and require audited activation before success."""
        lease = None
        try:
            lease = self.repository.acquire(identity)
            if lease is None:
                # Busy or concurrently completed: return a current owner-scoped result.
                current = self.repository.lookup(identity.owner_id, identity.operation_id)
                return self._result(self._record(current, identity))
            if (not isinstance(lease, UploadLease) or not isinstance(lease.token, UUID)
                    or self._record(lease.record, identity).status != 'pending'):
                raise UploadDependencyUnavailable()
            envelope = lease.record.envelope
            if envelope is None:
                envelope = self.wrapping.protect(lease, raw_wrapper)
                _ciphertext(envelope)
                self.repository.checkpoint_envelope(lease, envelope)
            else:
                _ciphertext(envelope)
            try:
                content = self.storage.get(identity.file_id)
            except StoredObjectMissing:
                self.storage.put(identity.file_id, parts.content)
            else:
                if not isinstance(content, bytes):
                    raise UploadDependencyUnavailable()
                if content != parts.content:
                    failed = self._record(self.repository.fail(lease), identity)
                    if failed.status != 'failed':
                        raise UploadDependencyUnavailable()
                    return self._result(failed)
            artifacts = ActivationArtifacts(canonical.manifest, canonical.encrypted_metadata,
                                            _binary(parts.signature), envelope)
            completed = self._record(self.repository.complete(lease, artifacts), identity)
            if completed.status != 'completed':
                raise UploadDependencyUnavailable()
            return self._result(completed)
        except (UploadDependencyUnavailable, StorageUnavailable, StorageConflict, KmsUnavailable):
            # Reservation was already confirmed; unknown outcomes are recoverable.
            return UploadResult()
        finally:
            if isinstance(lease, UploadLease):
                try:
                    self.repository.release(lease)
                except Exception:
                    # Bounded repository lease expiry is the crash/failure fallback.
                    pass
