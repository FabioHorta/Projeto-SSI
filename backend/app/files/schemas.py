"""Normative Pydantic schemas for the v1 owner-only file contract, validating already size-bounded multipart parts.
Signature and JCS verification are deliberately left to the crypto integration layer."""

from __future__ import annotations

import base64
import re
from collections import Counter
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from app.limits import (
    PLAINTEXT_FILE_MAX_BYTES as PLAINTEXT_FILE_MAX_BYTES,
    ENCRYPTED_METADATA_MAX_BYTES as ENCRYPTED_METADATA_MAX_BYTES,
    MANIFEST_MAX_BYTES as MANIFEST_MAX_BYTES,
    TOTAL_REQUEST_MAX_BYTES as TOTAL_REQUEST_MAX_BYTES,
    FILE_PAGE_DEFAULT_LIMIT as FILE_PAGE_DEFAULT_LIMIT,
    FILE_PAGE_MAX_LIMIT as FILE_PAGE_MAX_LIMIT,
)

FORMAT_VERSION = 1
INITIAL_REVISION = 1
CONTENT_MIN_BYTES = 16  # AES-GCM tag; an empty plaintext is permitted.
CONTENT_MAX_BYTES = PLAINTEXT_FILE_MAX_BYTES + 16
SIGNATURE_ENCODED_LENGTH = 86
SIGNATURE_DECODED_LENGTH = 64
WRAPPED_KEY_ENCODED_LENGTH = 512
WRAPPED_KEY_DECODED_LENGTH = 384

EXPECTED_MULTIPART_PARTS = frozenset(
    {"content", "encrypted_metadata", "manifest", "signature", "wrapped_key"}
)

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _parse_canonical_uuid(value: object) -> UUID:
    """Accept only lowercase, hyphenated UUID strings on the wire."""

    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        raise ValueError("canonical_uuid_required")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise ValueError("canonical_uuid_required") from None
    if str(parsed) != value:
        raise ValueError("canonical_uuid_required")
    return parsed


CanonicalUUID = Annotated[UUID, BeforeValidator(_parse_canonical_uuid)]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def _require_integer(value: object) -> int:
    """Reject equality-compatible booleans/floats before validating signed integer literals."""
    if type(value) is not int:
        raise ValueError("integer_required")
    return value


FormatVersion = Annotated[Literal[FORMAT_VERSION], BeforeValidator(_require_integer)]
InitialRevision = Annotated[Literal[INITIAL_REVISION], BeforeValidator(_require_integer)]


def _decode_canonical_base64url(
    value: object,
    *,
    decoded_length: int | None = None,
    min_decoded_length: int | None = None,
) -> bytes:
    if not isinstance(value, str) or not _BASE64URL_RE.fullmatch(value):
        raise ValueError("canonical_base64url_required")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        raise ValueError("canonical_base64url_required") from None
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != value:
        raise ValueError("canonical_base64url_required")
    if decoded_length is not None and len(decoded) != decoded_length:
        raise ValueError("decoded_length_invalid")
    if min_decoded_length is not None and len(decoded) < min_decoded_length:
        raise ValueError("decoded_length_invalid")
    return decoded


class WireModel(BaseModel):
    """Base for closed wire schemas; unknown fields fail safely."""

    model_config = ConfigDict(extra="forbid")


class DecryptedMetadata(WireModel):
    """Client-side plaintext schema; the backend stores only its ciphertext."""

    filename: str
    mime: str

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        encoded = value.encode("utf-8")
        if not encoded or len(encoded) > 255 or any(ord(char) < 32 for char in value):
            raise ValueError("filename_invalid")
        return value

    @field_validator("mime")
    @classmethod
    def validate_mime(cls, value: str) -> str:
        try:
            encoded = value.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("mime_invalid") from None
        if not encoded or len(encoded) > 127 or any(byte < 32 or byte == 127 for byte in encoded):
            raise ValueError("mime_invalid")
        return value


class EncryptedMetadataEnvelope(WireModel):
    format_version: FormatVersion
    nonce: str
    ciphertext: str = Field(max_length=ENCRYPTED_METADATA_MAX_BYTES)

    @field_validator("nonce")
    @classmethod
    def validate_nonce(cls, value: str) -> str:
        _decode_canonical_base64url(value, decoded_length=12)
        return value

    @field_validator("ciphertext")
    @classmethod
    def validate_ciphertext(cls, value: str) -> str:
        _decode_canonical_base64url(value, min_decoded_length=16)
        return value


class OwnerOnlyManifest(WireModel):
    format_version: FormatVersion
    file_id: CanonicalUUID
    revision: InitialRevision
    sharing_mode: Literal["owner_only"]
    owner_id: CanonicalUUID
    encryption_algorithm: Literal["AES-256-GCM"]
    content_nonce: str
    metadata_nonce: str
    content_sha256: Sha256Hex
    metadata_sha256: Sha256Hex
    wrapped_key_sha256: Sha256Hex
    rsa_key_id: CanonicalUUID
    signing_key_id: CanonicalUUID

    @field_validator("content_nonce", "metadata_nonce")
    @classmethod
    def validate_nonce(cls, value: str) -> str:
        _decode_canonical_base64url(value, decoded_length=12)
        return value

    @model_validator(mode="after")
    def require_distinct_nonces(self) -> "OwnerOnlyManifest":
        if self.content_nonce == self.metadata_nonce:
            raise ValueError("nonces_must_be_distinct")
        return self


class OwnerOnlyUploadParts(WireModel):
    """Validated values after bounded multipart parsing.
    Digest, signature, registered-key and KMS checks stay mandatory before a router may activate the file."""

    content: bytes = Field(min_length=CONTENT_MIN_BYTES, max_length=CONTENT_MAX_BYTES)
    encrypted_metadata: EncryptedMetadataEnvelope
    manifest: OwnerOnlyManifest
    signature: str
    wrapped_key: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != SIGNATURE_ENCODED_LENGTH:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=SIGNATURE_DECODED_LENGTH)
        return value

    @field_validator("wrapped_key")
    @classmethod
    def validate_wrapped_key(cls, value: str) -> str:
        if len(value) != WRAPPED_KEY_ENCODED_LENGTH:
            raise ValueError("wrapped_key_length_invalid")
        _decode_canonical_base64url(value, decoded_length=WRAPPED_KEY_DECODED_LENGTH)
        return value

    @model_validator(mode="after")
    def require_matching_metadata_nonce(self) -> "OwnerOnlyUploadParts":
        if self.encrypted_metadata.nonce != self.manifest.metadata_nonce:
            raise ValueError("metadata_nonce_mismatch")
        return self


class OwnerDeletionRequest(WireModel):
    """Owner-signed, short-lived authorization for one owner-only deletion."""

    domain: Literal["ssi-delete-request-v1"]
    request_id: CanonicalUUID
    action: Literal["delete"]
    file_id: CanonicalUUID
    revision: InitialRevision
    owner_id: CanonicalUUID
    signing_key_id: CanonicalUUID
    file_manifest_sha256: Sha256Hex
    nonce: str
    expires_at: str

    @field_validator("nonce")
    @classmethod
    def validate_deletion_nonce(cls, value: str) -> str:
        if len(value) != 43:
            raise ValueError("nonce_length_invalid")
        _decode_canonical_base64url(value, decoded_length=32)
        return value

    @field_validator("expires_at")
    @classmethod
    def validate_deletion_expiry_format(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("expiry_invalid") from None
        if parsed.utcoffset() != timezone.utc.utcoffset(parsed) or not value.endswith("+00:00"):
            raise ValueError("expiry_must_be_utc")
        if parsed.isoformat() != value:
            raise ValueError("expiry_format_invalid")
        return value


class SignedOwnerDeletion(WireModel):
    """A closed signed object and its detached raw ECDSA signature."""

    signed_request: OwnerDeletionRequest
    signature: str

    @field_validator("signature")
    @classmethod
    def validate_deletion_signature(cls, value: str) -> str:
        if len(value) != SIGNATURE_ENCODED_LENGTH:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=SIGNATURE_DECODED_LENGTH)
        return value


class FileRef(WireModel):
    file_id: CanonicalUUID
    revision: InitialRevision
    sharing_mode: Literal["owner_only"]


FILE_CURSOR_MAX_LENGTH = 128


class FileListResponse(WireModel):
    files: list[FileRef]
    next_cursor: str | None = Field(default=None, max_length=FILE_CURSOR_MAX_LENGTH)


class FileMetadataResponse(WireModel):
    encrypted_metadata: EncryptedMetadataEnvelope
    manifest: OwnerOnlyManifest
    signature: str
    wrapped_key: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        return OwnerOnlyUploadParts.validate_signature(value)

    @field_validator("wrapped_key")
    @classmethod
    def validate_wrapped_key(cls, value: str) -> str:
        return OwnerOnlyUploadParts.validate_wrapped_key(value)


class UploadAcceptedResponse(WireModel):
    operation_id: CanonicalUUID
    status: Literal["pending"] = "pending"


class PendingUploadStatus(WireModel):
    operation_id: CanonicalUUID
    status: Literal["pending"]


class CompletedUploadStatus(WireModel):
    operation_id: CanonicalUUID
    status: Literal["completed"]
    file: FileRef


class FailedUploadStatus(WireModel):
    operation_id: CanonicalUUID
    status: Literal["failed"]
    error_code: str = Field(min_length=1, max_length=64, pattern=r"^[A-Z][A-Z0-9_]*$")


UploadStatusResponse = Annotated[
    PendingUploadStatus | CompletedUploadStatus | FailedUploadStatus,
    Field(discriminator="status"),
]


class ErrorCode(str, Enum):
    AUTH_REQUIRED = "AUTH_REQUIRED"
    INVALID_REQUEST = "INVALID_REQUEST"
    REQUEST_FORBIDDEN = "REQUEST_FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    UPLOAD_CONFLICT = "UPLOAD_CONFLICT"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    INVALID_UPLOAD = "INVALID_UPLOAD"
    TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    UPLOAD_FAILED = "UPLOAD_FAILED"


class ErrorResponse(WireModel):
    code: ErrorCode
    message: str = Field(min_length=1, max_length=200)
    request_id: CanonicalUUID


def validate_multipart_part_names(names: list[str]) -> None:
    """Require exactly one of every version 1 part and reject all others."""

    counts = Counter(names)
    if set(counts) != EXPECTED_MULTIPART_PARTS or any(count != 1 for count in counts.values()):
        raise ValueError("invalid_multipart_parts")


def validate_part_payload_size(name: str, payload_size: int) -> None:
    """Validate a raw part size before decoding or buffering further."""

    if not isinstance(payload_size, int) or isinstance(payload_size, bool) or payload_size < 0:
        raise ValueError("invalid_part_size")
    bounds = {
        "content": (CONTENT_MIN_BYTES, CONTENT_MAX_BYTES),
        "encrypted_metadata": (1, ENCRYPTED_METADATA_MAX_BYTES),
        "manifest": (1, MANIFEST_MAX_BYTES),
        "signature": (SIGNATURE_ENCODED_LENGTH, SIGNATURE_ENCODED_LENGTH),
        "wrapped_key": (WRAPPED_KEY_ENCODED_LENGTH, WRAPPED_KEY_ENCODED_LENGTH),
    }
    try:
        minimum, maximum = bounds[name]
    except KeyError:
        raise ValueError("unknown_multipart_part") from None
    if not minimum <= payload_size <= maximum:
        raise ValueError("part_size_invalid")

