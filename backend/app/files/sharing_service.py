"""Version-2 shared-file upload and envelope activation service."""
from __future__ import annotations

import hashlib
from datetime import timedelta
from uuid import uuid4

import rfc8785
from cryptography.exceptions import InvalidSignature
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.audit import record_audit_event
from app.auth.key_registry import resolve_public_key, verify_raw_signature
from app.kms import KmsUnavailable
from app.models import AuditOutcome
from app.storage import StorageConflict, StorageUnavailable, object_key

from .schemas import ErrorCode, _decode_canonical_base64url
from .persistence_models import EncryptedFile
from .sharing_models import SharedFile, SharedRecipient
from .sharing_schemas import SharedUploadPayload
from .envelopes import EnvelopeProtection, RecipientEnvelope
from .upload_ports import SharedActivationLease, UploadDependencyUnavailable

ACTIVATION_LEASE_SECONDS = 120


class SharedUploadError(Exception):
    def __init__(self, code: ErrorCode):
        self.code = code
        super().__init__(code.value)


def _audit(db, actor, file_id, action, metadata, *, commit=False):
    record_audit_event(
        db, actor_id=actor.id, actor_label=actor.pseudonym, action=action,
        resource_type="shared_file", resource_id=file_id, outcome=AuditOutcome.SUCCESS,
        event_metadata=metadata, commit=commit,
    )


class SharedFileService:
    def __init__(self, *, db: Session, kms, storage, repository):
        self.db, self.kms, self.storage, self.repository = db, kms, storage, repository

    def _verify_payload(self, owner, payload: SharedUploadPayload):
        manifest, policy = payload.manifest, payload.policy
        if manifest.owner_id != owner.id:
            raise SharedUploadError(ErrorCode.REQUEST_FORBIDDEN)
        if (hashlib.sha256(payload.content).hexdigest() != manifest.content_sha256
                or hashlib.sha256(rfc8785.dumps(payload.encrypted_metadata.model_dump(mode="json"))).hexdigest()
                != manifest.metadata_sha256):
            raise SharedUploadError(ErrorCode.INVALID_UPLOAD)
        policy_dict = policy.model_dump(mode="json")
        policy_digest = hashlib.sha256(rfc8785.dumps(policy_dict)).hexdigest()
        if manifest.policy_digest != policy_digest:
            raise SharedUploadError(ErrorCode.INVALID_UPLOAD)
        if policy.policy_id != manifest.policy_id:
            raise SharedUploadError(ErrorCode.INVALID_UPLOAD)
        signing_key = resolve_public_key(self.db, owner.id, manifest.signing_key_id, "ecdsa-signing")
        if signing_key is None:
            raise SharedUploadError(ErrorCode.REQUEST_FORBIDDEN)
        try:
            canonical_manifest = rfc8785.dumps(manifest.model_dump(mode="json"))
            verify_raw_signature(
                signing_key,
                _decode_canonical_base64url(payload.signature, decoded_length=64),
                canonical_manifest,
            )
        except (InvalidSignature, ValueError, TypeError):
            raise SharedUploadError(ErrorCode.REQUEST_FORBIDDEN) from None
        for recipient in policy.recipients:
            rsa_key = resolve_public_key(self.db, recipient.participant_id, recipient.rsa_key_id, "rsa-oaep")
            if rsa_key is None:
                raise SharedUploadError(ErrorCode.REQUEST_FORBIDDEN)
        return canonical_manifest, rfc8785.dumps(policy_dict), policy_digest

    def upload(self, owner, payload: SharedUploadPayload):
        try:
            canonical_manifest, canonical_policy, policy_digest = self._verify_payload(owner, payload)
            manifest = payload.manifest
            manifest_data = manifest.model_dump(mode="json")
            metadata = rfc8785.dumps(payload.encrypted_metadata.model_dump(mode="json"))
            now = self.repository.database_now()
            file = self.db.scalar(
                select(SharedFile).where(SharedFile.file_id == manifest.file_id).with_for_update()
            )
            if file is None:
                if self.db.get(EncryptedFile, manifest.file_id) is not None:
                    raise SharedUploadError(ErrorCode.UPLOAD_CONFLICT)
                pending = self.db.scalar(select(func.count()).select_from(SharedFile).where(
                    SharedFile.owner_id == owner.id,
                    SharedFile.status.in_(("PENDING_KEY", "KEY_READY", "ACTIVATING")),
                ))
                active = self.db.scalar(select(func.count()).select_from(SharedFile).where(
                    SharedFile.owner_id == owner.id, SharedFile.status == "ACTIVE",
                ))
                if pending >= self.repository.max_pending or pending + active >= self.repository.max_active:
                    raise SharedUploadError(ErrorCode.UPLOAD_CONFLICT)
                file = SharedFile(
                    file_id=manifest.file_id, owner_id=owner.id, revision=manifest.revision,
                    sharing_mode=manifest.sharing_mode, policy_id=manifest.policy_id,
                    policy_digest=policy_digest, policy_payload=payload.policy.model_dump(mode="json"),
                    manifest_payload=manifest_data, canonical_manifest=canonical_manifest.decode("utf-8"),
                    manifest_signature=_decode_canonical_base64url(payload.signature, decoded_length=64),
                    content_object_key=object_key(manifest.file_id), canonical_metadata=metadata,
                    status="PENDING_KEY", created_at=now, updated_at=now,
                )
                self.db.add(file)
                _audit(self.db, owner, manifest.file_id, "shared_file.upload.reserved",
                       {"sharing_mode": manifest.sharing_mode, "policy_digest": policy_digest}, commit=False)
                self.db.commit()
                return {"file_id": str(manifest.file_id), "status": "PENDING_KEY"}, 202

            if (file.owner_id != owner.id or file.canonical_manifest != canonical_manifest.decode("utf-8")
                    or file.policy_digest != policy_digest or file.canonical_metadata != metadata):
                raise SharedUploadError(ErrorCode.UPLOAD_CONFLICT)
            if file.status == "ACTIVE":
                return {"file_id": str(file.file_id), "status": "ACTIVE"}, 200
            if file.status == "PENDING_KEY":
                return {"file_id": str(file.file_id), "status": "PENDING_KEY"}, 202
            if file.status not in {"KEY_READY", "ACTIVATING"}:
                raise SharedUploadError(ErrorCode.UPLOAD_CONFLICT)
            if file.status == "ACTIVATING" and file.activation_expires_at and file.activation_expires_at > now:
                return {"file_id": str(file.file_id), "status": "ACTIVATING"}, 202
            lease_token = uuid4()
            file.status = "ACTIVATING"
            file.activation_token = lease_token
            file.activation_expires_at = now + timedelta(seconds=ACTIVATION_LEASE_SECONDS)
            file.updated_at = now
            self.db.commit()

            lease = SharedActivationLease(manifest.file_id, lease_token)
            envelope_crypto = EnvelopeProtection(repository=self.repository, kms=self.kms)
            values = [RecipientEnvelope(
                participant_id=entry.participant_id,
                rsa_ciphertext=_decode_canonical_base64url(entry.encrypted_envelope, decoded_length=384),
                share_index=entry.share_index,
            ) for entry in payload.recipient_envelopes]
            protected_by_participant = envelope_crypto.protect(lease, values)
            protected = [(entry, protected_by_participant[entry.participant_id])
                         for entry in payload.recipient_envelopes]
            try:
                self.storage.put(manifest.file_id, payload.content)
            except StorageConflict:
                existing = self.storage.get(manifest.file_id)
                if hashlib.sha256(existing).hexdigest() != manifest.content_sha256:
                    raise StorageUnavailable("Stored shared content conflicts with the signed manifest.") from None

            now = self.repository.database_now()
            file = self.db.scalar(
                select(SharedFile).where(SharedFile.file_id == manifest.file_id).with_for_update()
            )
            if (file is None or file.status != "ACTIVATING" or file.activation_token != lease_token
                    or file.activation_expires_at is None or file.activation_expires_at <= now):
                raise SharedUploadError(ErrorCode.UPLOAD_CONFLICT)
            transit_version = None
            for index, (entry, wrapped) in enumerate(protected, start=1):
                version = wrapped.split(":", 2)[1]
                if transit_version is None:
                    transit_version = int(version[1:])
                self.db.add(SharedRecipient(
                    file_id=manifest.file_id, participant_id=entry.participant_id,
                    rsa_key_id=entry.rsa_key_id, share_index=entry.share_index or index,
                    envelope_sha256=entry.envelope_sha256, share_commitment=entry.share_commitment,
                    protected_envelope=wrapped,
                ))
            file.key_version = transit_version
            file.status = "ACTIVE"
            file.activation_token = file.activation_expires_at = None
            file.updated_at = now
            _audit(self.db, owner, manifest.file_id, "shared_file.upload.activated",
                   {"sharing_mode": manifest.sharing_mode, "policy_digest": policy_digest}, commit=False)
            self.db.commit()
            return {"file_id": str(manifest.file_id), "status": "ACTIVE"}, 201
        except SharedUploadError:
            self.db.rollback()
            raise
        except SQLAlchemyError:
            self.db.rollback()
            raise SharedUploadError(ErrorCode.SERVICE_UNAVAILABLE) from None
        except (KmsUnavailable, StorageUnavailable, UploadDependencyUnavailable):
            self.db.rollback()
            raise SharedUploadError(ErrorCode.SERVICE_UNAVAILABLE) from None
        except (ValueError, TypeError):
            self.db.rollback()
            raise SharedUploadError(ErrorCode.INVALID_UPLOAD) from None
