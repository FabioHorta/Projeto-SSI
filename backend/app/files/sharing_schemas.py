"""Closed version-2 sharing control payloads matching the browser crypto contracts."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from .schemas import (
    CONTENT_MAX_BYTES, CONTENT_MIN_BYTES, CanonicalUUID, EncryptedMetadataEnvelope,
    InitialRevision, Sha256Hex, WireModel, _decode_canonical_base64url,
)


class CollectiveRecipient(WireModel):
    participant_id: CanonicalUUID
    rsa_key_id: CanonicalUUID
    share_index: int = Field(ge=1, le=10, strict=True)
    envelope_sha256: Sha256Hex
    share_commitment: Sha256Hex


class CollectivePolicy(WireModel):
    domain: Literal["ssi-collective-policy-v1"]
    policy_id: CanonicalUUID
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    owner_id: CanonicalUUID
    sharing_mode: Literal["threshold"]
    threshold_k: int = Field(ge=2, le=10, strict=True)
    total_n: int = Field(ge=2, le=10, strict=True)
    recipients: list[CollectiveRecipient] = Field(min_length=2, max_length=10)

    @model_validator(mode="after")
    def validate_policy(self):
        if self.threshold_k > self.total_n or self.total_n != len(self.recipients):
            raise ValueError("invalid_policy_threshold")
        ids = [row.participant_id for row in self.recipients]
        if len(set(ids)) != len(ids) or self.owner_id not in ids:
            raise ValueError("invalid_policy_participants")
        if [row.share_index for row in self.recipients] != list(range(1, len(ids) + 1)):
            raise ValueError("invalid_policy_share_order")
        return self


class DirectRecipient(WireModel):
    participant_id: CanonicalUUID
    rsa_key_id: CanonicalUUID
    envelope_sha256: Sha256Hex


class DirectPolicy(WireModel):
    domain: Literal["ssi-direct-policy-v1"]
    policy_id: CanonicalUUID
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    owner_id: CanonicalUUID
    sharing_mode: Literal["direct"]
    total_n: int = Field(ge=1, le=10, strict=True)
    recipients: list[DirectRecipient] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def validate_policy(self):
        ids = [row.participant_id for row in self.recipients]
        if self.total_n != len(ids) or len(set(ids)) != len(ids) or self.owner_id not in ids:
            raise ValueError("invalid_direct_policy_recipients")
        return self


class SharedManifest(WireModel):
    domain: Literal["ssi-shared-file-manifest-v2"]
    format_version: Literal[2]
    file_id: CanonicalUUID
    revision: InitialRevision
    owner_id: CanonicalUUID
    sharing_mode: Literal["direct", "threshold"]
    encryption_algorithm: Literal["AES-256-GCM"]
    content_nonce: str
    metadata_nonce: str
    content_sha256: Sha256Hex
    metadata_sha256: Sha256Hex
    policy_id: CanonicalUUID
    policy_digest: Sha256Hex
    signing_key_id: CanonicalUUID

    @field_validator("content_nonce", "metadata_nonce")
    @classmethod
    def validate_manifest_nonce(cls, value: str) -> str:
        _decode_canonical_base64url(value, decoded_length=12)
        return value


class SharedRecipientEnvelope(WireModel):
    participant_id: CanonicalUUID
    rsa_key_id: CanonicalUUID
    encrypted_envelope: str
    envelope_sha256: Sha256Hex
    share_index: int | None = Field(default=None, ge=1, le=10, strict=True)
    share_commitment: Sha256Hex | None = None

    @field_validator("encrypted_envelope")
    @classmethod
    def validate_encrypted_envelope(cls, value: str) -> str:
        _decode_canonical_base64url(value, decoded_length=384)
        return value

    @model_validator(mode="after")
    def validate_envelope_digest(self):
        raw = _decode_canonical_base64url(self.encrypted_envelope, decoded_length=384)
        if hashlib.sha256(raw).hexdigest() != self.envelope_sha256:
            raise ValueError("shared_envelope_digest_invalid")
        return self


class SharedUploadPayload(WireModel):
    """The signed v2 manifest, immutable policy and recipient RSA envelopes."""
    content: bytes = Field(min_length=CONTENT_MIN_BYTES, max_length=CONTENT_MAX_BYTES)
    encrypted_metadata: EncryptedMetadataEnvelope
    manifest: SharedManifest
    signature: str
    policy: DirectPolicy | CollectivePolicy
    recipient_envelopes: list[SharedRecipientEnvelope] = Field(min_length=1, max_length=10)

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value

    @model_validator(mode="after")
    def validate_bindings(self):
        manifest, policy = self.manifest, self.policy
        if (manifest.file_id != policy.file_id or manifest.revision != policy.revision
                or manifest.owner_id != policy.owner_id or manifest.sharing_mode != policy.sharing_mode
                or manifest.policy_id != policy.policy_id
                or self.encrypted_metadata.nonce != manifest.metadata_nonce):
            raise ValueError("shared_upload_context_mismatch")
        if manifest.content_nonce == manifest.metadata_nonce:
            raise ValueError("shared_upload_nonce_reuse")
        rows = self.recipient_envelopes
        if [(r.participant_id, r.rsa_key_id) for r in rows] != [
            (r.participant_id, r.rsa_key_id) for r in policy.recipients
        ]:
            raise ValueError("shared_upload_recipient_mismatch")
        for i, (row, recipient) in enumerate(zip(rows, policy.recipients)):
            if row.envelope_sha256 != recipient.envelope_sha256:
                raise ValueError("shared_envelope_digest_mismatch")
            if manifest.sharing_mode == "threshold":
                if (row.share_index != recipient.share_index or row.share_commitment != recipient.share_commitment
                        or row.share_index != i + 1):
                    raise ValueError("shared_share_context_mismatch")
            elif row.share_index is not None or row.share_commitment is not None:
                raise ValueError("direct_envelope_has_share_fields")
        return self


class SignedObject(WireModel):
    signed_request: dict
    signature: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value


class OpenRequestObject(WireModel):
    domain: Literal["ssi-open-request-v1"]
    request_id: CanonicalUUID
    action: Literal["open"]
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    policy_digest: Sha256Hex
    initiator_id: CanonicalUUID
    initiator_signing_key_id: CanonicalUUID
    ephemeral_rsa_jwk: dict
    nonce: str
    expires_at: str

    @field_validator("nonce")
    @classmethod
    def validate_nonce(cls, value: str) -> str:
        if len(value) != 43:
            raise ValueError("nonce_length_invalid")
        _decode_canonical_base64url(value, decoded_length=32)
        return value

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("expiry_invalid") from None
        if parsed.utcoffset() != timezone.utc.utcoffset(parsed) or not value.endswith("+00:00"):
            raise ValueError("expiry_must_be_utc")
        if parsed.isoformat() != value:
            raise ValueError("expiry_format_invalid")
        return value


class SignedOpenRequest(WireModel):
    signed_request: OpenRequestObject
    signature: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value


class OpenApprovalObject(WireModel):
    domain: Literal["ssi-open-approval-v1"]
    request_id: CanonicalUUID
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    policy_digest: Sha256Hex
    participant_id: CanonicalUUID
    participant_signing_key_id: CanonicalUUID
    share_index: int = Field(ge=1, le=10, strict=True)
    share_commitment: Sha256Hex
    forwarded_envelope_sha256: Sha256Hex
    expires_at: str


class SignedOpenApproval(WireModel):
    signed_approval: OpenApprovalObject
    signature: str
    forwarded_envelope: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value

    @field_validator("forwarded_envelope")
    @classmethod
    def validate_forwarded_envelope(cls, value: str) -> str:
        _decode_canonical_base64url(value, decoded_length=384)
        return value


class DeleteRequestObject(WireModel):
    domain: Literal["ssi-delete-request-v1"]
    request_id: CanonicalUUID
    action: Literal["delete"]
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    policy_digest: Sha256Hex
    owner_id: CanonicalUUID
    owner_signing_key_id: CanonicalUUID
    nonce: str
    expires_at: str

    @field_validator("nonce")
    @classmethod
    def validate_nonce(cls, value: str) -> str:
        if len(value) != 43:
            raise ValueError("nonce_length_invalid")
        _decode_canonical_base64url(value, decoded_length=32)
        return value

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("expiry_invalid") from None
        if parsed.utcoffset() != timezone.utc.utcoffset(parsed) or not value.endswith("+00:00"):
            raise ValueError("expiry_must_be_utc")
        if parsed.isoformat() != value:
            raise ValueError("expiry_format_invalid")
        return value


class SignedDeleteRequest(WireModel):
    signed_request: DeleteRequestObject
    signature: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value


class DeleteApprovalObject(WireModel):
    domain: Literal["ssi-delete-approval-v1"]
    request_id: CanonicalUUID
    file_id: CanonicalUUID
    revision: int = Field(ge=1, strict=True)
    policy_digest: Sha256Hex
    participant_id: CanonicalUUID
    participant_signing_key_id: CanonicalUUID
    expires_at: str

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("expiry_invalid") from None
        if parsed.utcoffset() != timezone.utc.utcoffset(parsed) or not value.endswith("+00:00"):
            raise ValueError("expiry_must_be_utc")
        if parsed.isoformat() != value:
            raise ValueError("expiry_format_invalid")
        return value


class SignedDeleteApproval(WireModel):
    signed_approval: DeleteApprovalObject
    signature: str

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        if len(value) != 86:
            raise ValueError("signature_length_invalid")
        _decode_canonical_base64url(value, decoded_length=64)
        return value
