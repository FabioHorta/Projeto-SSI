"""Routes for v2 shared-file upload and authorized direct-file reads."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import rfc8785
from cryptography.exceptions import InvalidSignature
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException

from app.auth.audit import record_audit_event
from app.auth.key_registry import resolve_public_key, validate_public_jwk, verify_raw_signature, encode64
from app.auth.session_dependencies import get_file_session_context, get_csrf_file_session_context
from app.db import get_db
from app.kms import KmsUnavailable
from app.limits import BODY_READ_SECONDS
from app.models import AuditOutcome
from app.models import User
from app.storage import StoredObjectMissing, StorageUnavailable
from .http_support import BoundedMultiPartParser, PartTooLarge, problem, unique_json, read_bounded_body
from .schemas import (
    CONTENT_MAX_BYTES, CONTENT_MIN_BYTES, ENCRYPTED_METADATA_MAX_BYTES,
    MANIFEST_MAX_BYTES, TOTAL_REQUEST_MAX_BYTES, ErrorCode, _decode_canonical_base64url,
)
from .sharing_models import SharedFile, SharedRecipient
from .sharing_models import (
    CollectiveDeletionApproval, CollectiveDeletionRequest, OpeningApproval,
    OpeningRequest, SharedFileDeletion,
)
from .envelopes import EnvelopeProtection, RecipientEnvelope
from .sharing_schemas import (
    OpenApprovalObject, OpenRequestObject, SharedUploadPayload,
    SignedOpenRequest, SignedOpenApproval,
    SignedDeleteRequest, SignedDeleteApproval,
)
from .sharing_service import SharedFileService, SharedUploadError
from .upload_ports import UploadDependencyUnavailable

router = APIRouter(tags=["shared-files"])
OPEN_REQUEST_TTL = timedelta(minutes=5)


def _readable_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json)


async def _shared_payload(request: Request) -> SharedUploadPayload:
    """Read one bounded v2 multipart request before parsing signed control objects."""
    lengths = request.headers.getlist("content-length")
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
        raise ValueError("content_length_required")
    if int(lengths[0]) > TOTAL_REQUEST_MAX_BYTES:
        raise OverflowError("request_too_large")
    bounded = await read_bounded_body(request, TOTAL_REQUEST_MAX_BYTES, BODY_READ_SECONDS)
    bounds = {
        "content": CONTENT_MAX_BYTES,
        "encrypted_metadata": ENCRYPTED_METADATA_MAX_BYTES,
        "manifest": MANIFEST_MAX_BYTES,
        "signature": 86,
        "policy": MANIFEST_MAX_BYTES,
        "recipient_envelopes": MANIFEST_MAX_BYTES,
    }
    parser = BoundedMultiPartParser(
        bounded.headers, bounded.stream(), max_files=1, max_fields=5,
        max_part_size=MANIFEST_MAX_BYTES, part_limits=bounds, default_part_limit=MANIFEST_MAX_BYTES,
    )
    form = await parser.parse()
    try:
        rows = form.multi_items()
        expected = {"content", "encrypted_metadata", "manifest", "signature", "policy", "recipient_envelopes"}
        if len(rows) != len(expected) or {name for name, _ in rows} != expected:
            raise ValueError("multipart_fields_invalid")
        values = {}
        for name, value in rows:
            if name == "content":
                if not isinstance(value, UploadFile):
                    raise ValueError("content_file_required")
                raw = await value.read(CONTENT_MAX_BYTES + 1)
                if not CONTENT_MIN_BYTES <= len(raw) <= CONTENT_MAX_BYTES:
                    raise OverflowError("content_size_invalid")
                values[name] = raw
                continue
            if isinstance(value, UploadFile):
                raise ValueError("unexpected_file_part")
            encoded = value.encode("utf-8")
            if len(encoded) > bounds[name]:
                raise OverflowError("control_part_too_large")
            values[name] = encoded
        for name in ("encrypted_metadata", "manifest", "policy", "recipient_envelopes"):
            values[name] = _readable_json(values[name])
        values["signature"] = values["signature"].decode("ascii")
        return SharedUploadPayload.model_validate(values)
    finally:
        await form.close()


def _file_service(request: Request, db):
    runtime = request.app.state.file_service_provider.get()
    return SharedFileService(db=db, kms=runtime.kms, storage=runtime.storage, repository=runtime.repository)


def _envelope_protection(request: Request) -> EnvelopeProtection:
    runtime = request.app.state.file_service_provider.get()
    return EnvelopeProtection(repository=runtime.repository, kms=runtime.kms)


def _audit_read(db, loaded, file, action):
    record_audit_event(
        db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
        action=action, resource_type="shared_file", resource_id=file.file_id,
        outcome=AuditOutcome.SUCCESS, event_metadata={"sharing_mode": file.sharing_mode},
        request_id=str(uuid4()),
    )


def _database_now(db):
    now = db.scalar(select(func.clock_timestamp()))
    return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now


def _expiry(value, now):
    try:
        expiry = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError("expiry_invalid") from None
    if (expiry.tzinfo is None or expiry.utcoffset() != timedelta(0) or not value.endswith("+00:00")
            or expiry.isoformat() != value or expiry <= now or expiry > now + OPEN_REQUEST_TTL):
        raise ValueError("expiry_invalid")
    return expiry


def _verify_signed(db, user_id, key_id, payload, signature):
    public_key = resolve_public_key(db, user_id, key_id, "ecdsa-signing")
    if public_key is None:
        raise PermissionError("signing_key_invalid")
    canonical = rfc8785.dumps(payload.model_dump(mode="json"))
    try:
        verify_raw_signature(public_key, _decode_canonical_base64url(signature, decoded_length=64), canonical)
    except (InvalidSignature, ValueError, TypeError):
        raise PermissionError("signature_invalid") from None
    return canonical


def _authorize_shared_deletion(db, file, deletion_request, now):
    if file.key_version is None or file.status != "ACTIVE":
        raise ValueError("shared_file_key_not_ready")
    owner = db.get(User, file.owner_id)
    file.status = "DELETE_PENDING"
    file.tombstoned_at = now
    file.updated_at = now
    deletion_request.state = "AUTHORIZED"
    db.add(SharedFileDeletion(
        file_id=file.file_id, owner_id=file.owner_id, request_id=deletion_request.id,
        key_version=file.key_version, state="KE_DESTRUCTION_PENDING",
        requested_at=now, updated_at=now,
    ))
    record_audit_event(
        db, actor_id=file.owner_id, actor_label=owner.pseudonym if owner else None,
        action="shared_file.delete.intent", resource_type="shared_file",
        resource_id=file.file_id, outcome=AuditOutcome.SUCCESS,
        event_metadata={"request_id": str(deletion_request.id),
                        "policy_digest": file.policy_digest,
                        "threshold_k": file.policy_payload.get("threshold_k", 1)},
        request_id=str(uuid4()), commit=False,
    )


@router.post("/shared-files/{file_id}/open-requests", status_code=201)
def create_open_request(file_id: str, body: SignedOpenRequest, loaded=Depends(get_csrf_file_session_context),
                        db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        signed = body.signed_request
        if str(identifier) != file_id or signed.file_id != identifier:
            raise ValueError("file_id_invalid")
        now = _database_now(db)
        file, recipient = _shared_file(db, identifier, loaded.user.id)
        if file is None or file.sharing_mode != "threshold":
            return problem(ErrorCode.NOT_FOUND)
        if (signed.initiator_id != loaded.user.id or signed.revision != file.revision
                or signed.policy_digest != file.policy_digest or signed.action != "open"):
            return problem(ErrorCode.REQUEST_FORBIDDEN)
        _expiry(signed.expires_at, now)
        validate_public_jwk(signed.ephemeral_rsa_jwk, "rsa-oaep")
        canonical = _verify_signed(db, loaded.user.id, signed.initiator_signing_key_id, signed, body.signature)
        existing = db.get(OpeningRequest, signed.request_id)
        if existing is not None:
            return problem(ErrorCode.UPLOAD_CONFLICT)
        row = OpeningRequest(
            id=signed.request_id, file_id=identifier, initiator_id=loaded.user.id,
            canonical_payload=canonical.decode("utf-8"), payload=signed.model_dump(mode="json"),
            signature=_decode_canonical_base64url(body.signature, decoded_length=64),
            expires_at=_expiry(signed.expires_at, now), state="PENDING", created_at=now,
        )
        db.add(row)
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.open_request.created", resource_type="shared_file",
            resource_id=identifier, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(row.id), "policy_digest": file.policy_digest},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"request_id": str(row.id), "state": row.state,
                             "expires_at": row.expires_at.isoformat()}, status_code=201,
                            headers={"Cache-Control": "no-store"})
    except (ValueError, PermissionError):
        db.rollback()
        return problem(ErrorCode.REQUEST_FORBIDDEN)
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.post("/open-requests/{request_id}/approvals", status_code=201)
def approve_open_request(request_id: str, body: SignedOpenApproval, request: Request,
                         loaded=Depends(get_csrf_file_session_context), db=Depends(get_db)):
    try:
        identifier = UUID(request_id)
        if str(identifier) != request_id or body.signed_approval.request_id != identifier:
            raise ValueError("request_id_invalid")
        now = _database_now(db)
        operation = db.scalar(select(OpeningRequest).where(OpeningRequest.id == identifier).with_for_update())
        if operation is None or operation.state != "PENDING" or operation.expires_at <= now:
            return problem(ErrorCode.NOT_FOUND)
        file = db.scalar(select(SharedFile).where(
            SharedFile.file_id == operation.file_id, SharedFile.status == "ACTIVE"
        ).with_for_update())
        if file is None or file.sharing_mode != "threshold":
            return problem(ErrorCode.NOT_FOUND)
        approval = body.signed_approval
        payload_request = operation.payload
        policy = file.policy_payload
        participant = db.get(SharedRecipient, (file.file_id, loaded.user.id))
        if participant is None:
            return problem(ErrorCode.REQUEST_FORBIDDEN)
        matches = (
            approval.participant_id == loaded.user.id
            and approval.file_id == file.file_id
            and approval.revision == file.revision
            and approval.policy_digest == file.policy_digest
            and approval.expires_at == payload_request["expires_at"]
            and approval.share_index == participant.share_index
            and approval.share_commitment == participant.share_commitment
            and approval.forwarded_envelope_sha256 == hashlib.sha256(
                _decode_canonical_base64url(body.forwarded_envelope, decoded_length=384)
            ).hexdigest()
        )
        if not matches:
            return problem(ErrorCode.REQUEST_FORBIDDEN)
        _expiry(approval.expires_at, now)
        canonical = _verify_signed(db, loaded.user.id, approval.participant_signing_key_id,
                                   approval, body.signature)
        if db.scalar(select(OpeningApproval.id).where(
            OpeningApproval.request_id == identifier,
            OpeningApproval.participant_id == loaded.user.id,
        )) is not None:
            return problem(ErrorCode.UPLOAD_CONFLICT)
        raw_forwarded = _decode_canonical_base64url(body.forwarded_envelope, decoded_length=384)
        protected = _envelope_protection(request).protect_one(file.file_id, RecipientEnvelope(
            participant_id=loaded.user.id, rsa_ciphertext=raw_forwarded,
            share_index=participant.share_index,
        ))
        row = OpeningApproval(
            id=uuid4(), request_id=identifier, participant_id=loaded.user.id,
            canonical_payload=canonical.decode("utf-8"), payload=approval.model_dump(mode="json"),
            signature=_decode_canonical_base64url(body.signature, decoded_length=64),
            protected_forwarded_envelope=protected, created_at=now,
        )
        db.add(row)
        db.flush()
        count = db.scalar(select(func.count()).select_from(OpeningApproval).where(
            OpeningApproval.request_id == identifier
        ))
        threshold = policy["threshold_k"]
        if count >= threshold:
            operation.state = "READY"
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.open_request.approved", resource_type="shared_file",
            resource_id=file.file_id, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(identifier), "approval_count": count,
                            "state": operation.state},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"request_id": str(identifier), "approval_count": count,
                             "required": threshold, "state": operation.state}, status_code=201,
                            headers={"Cache-Control": "no-store"})
    except (ValueError, PermissionError):
        db.rollback()
        return problem(ErrorCode.REQUEST_FORBIDDEN)
    except (SQLAlchemyError, UploadDependencyUnavailable, KmsUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/open-requests/{request_id}")
def read_open_request(request_id: str, loaded=Depends(get_file_session_context), db=Depends(get_db)):
    try:
        identifier = UUID(request_id)
        if str(identifier) != request_id:
            raise ValueError
        operation = db.get(OpeningRequest, identifier)
        if operation is None:
            return problem(ErrorCode.NOT_FOUND)
        file, _ = _shared_file(db, operation.file_id, loaded.user.id)
        if file is None:
            return problem(ErrorCode.NOT_FOUND)
        count = db.scalar(select(func.count()).select_from(OpeningApproval).where(
            OpeningApproval.request_id == identifier
        ))
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.open_request.status.read", resource_type="shared_file",
            resource_id=file.file_id, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(identifier), "approval_count": count},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"request_id": str(identifier), "file_id": str(file.file_id),
                             "state": operation.state, "approval_count": count,
                             "required": file.policy_payload["threshold_k"],
                             "expires_at": operation.expires_at.isoformat()},
                            headers={"Cache-Control": "no-store"})
    except (ValueError, TypeError):
        return problem(ErrorCode.INVALID_REQUEST)
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/open-requests/{request_id}/bundle")
def open_bundle(request_id: str, request: Request, loaded=Depends(get_file_session_context),
                db=Depends(get_db)):
    try:
        identifier = UUID(request_id)
        if str(identifier) != request_id:
            raise ValueError
        now = _database_now(db)
        operation = db.get(OpeningRequest, identifier)
        if (operation is None or operation.initiator_id != loaded.user.id
                or operation.state != "READY" or operation.expires_at <= now):
            return problem(ErrorCode.NOT_FOUND)
        file = db.get(SharedFile, operation.file_id)
        if file is None or file.status != "ACTIVE":
            return problem(ErrorCode.NOT_FOUND)
        request_payload = OpenRequestObject.model_validate(operation.payload)
        request_canonical = rfc8785.dumps(request_payload.model_dump(mode="json"))
        if request_canonical.decode("utf-8") != operation.canonical_payload:
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        request_key = resolve_public_key(
            db, operation.initiator_id, request_payload.initiator_signing_key_id, "ecdsa-signing"
        )
        if request_key is None:
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        verify_raw_signature(request_key, operation.signature, request_canonical)
        if (request_payload.file_id != file.file_id or request_payload.initiator_id != operation.initiator_id
                or request_payload.policy_digest != file.policy_digest):
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        protection = _envelope_protection(request)
        bundle = []
        approvals = db.scalars(select(OpeningApproval).where(
            OpeningApproval.request_id == identifier
        ).order_by(OpeningApproval.created_at, OpeningApproval.participant_id)).all()
        for approval in approvals:
            signer = OpenApprovalObject.model_validate(approval.payload)
            signer_data = signer.model_dump(mode="json")
            signer_bytes = rfc8785.dumps(signer_data)
            recipient = db.get(SharedRecipient, (file.file_id, approval.participant_id))
            if (signer_bytes.decode("utf-8") != approval.canonical_payload or recipient is None
                    or signer.request_id != operation.id or signer.file_id != file.file_id
                    or signer.revision != file.revision or signer.policy_digest != file.policy_digest
                    or signer.participant_id != approval.participant_id
                    or signer.expires_at != request_payload.expires_at
                    or signer.share_index != recipient.share_index
                    or signer.share_commitment != recipient.share_commitment):
                return problem(ErrorCode.SERVICE_UNAVAILABLE)
            key = resolve_public_key(db, approval.participant_id,
                                     signer.participant_signing_key_id, "ecdsa-signing")
            if key is None:
                return problem(ErrorCode.SERVICE_UNAVAILABLE)
            verify_raw_signature(key, approval.signature, signer_bytes)
            forwarded = protection.unwrap(
                file.file_id, approval.participant_id, signer.share_index,
                approval.protected_forwarded_envelope,
            )
            if (not isinstance(forwarded, bytes) or len(forwarded) != 384
                    or hashlib.sha256(forwarded).hexdigest() != signer.forwarded_envelope_sha256):
                return problem(ErrorCode.SERVICE_UNAVAILABLE)
            bundle.append({"approval": signer_data, "signature": encode64(approval.signature),
                           "forwarded_envelope": encode64(forwarded)})
        if len(bundle) < file.policy_payload["threshold_k"]:
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.open_request.bundle.read", resource_type="shared_file",
            resource_id=file.file_id, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(identifier), "approval_count": len(bundle)},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"request": operation.payload, "signature": encode64(operation.signature),
                             "approvals": bundle}, headers={"Cache-Control": "no-store"})
    except (ValueError, TypeError, InvalidSignature):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)
    except (SQLAlchemyError, UploadDependencyUnavailable, KmsUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.post("/shared-files/{file_id}/deletion-requests", status_code=201)
def create_shared_deletion_request(file_id: str, body: SignedDeleteRequest,
                                   loaded=Depends(get_csrf_file_session_context), db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        signed = body.signed_request
        if str(identifier) != file_id or signed.file_id != identifier:
            raise ValueError("file_id_invalid")
        now = _database_now(db)
        file = db.scalar(select(SharedFile).where(
            SharedFile.file_id == identifier, SharedFile.status == "ACTIVE"
        ).with_for_update())
        if file is None:
            return problem(ErrorCode.NOT_FOUND)
        if (signed.owner_id != loaded.user.id or signed.owner_id != file.owner_id
                or signed.revision != file.revision or signed.policy_digest != file.policy_digest):
            return problem(ErrorCode.REQUEST_FORBIDDEN)
        expiry = _expiry(signed.expires_at, now)
        canonical = _verify_signed(db, loaded.user.id, signed.owner_signing_key_id,
                                   signed, body.signature)
        # DEC4: a quorum that expired closes as EXPIRED; it neither deletes nor blocks a new request.
        for stale in db.scalars(select(CollectiveDeletionRequest).where(
            CollectiveDeletionRequest.file_id == identifier,
            CollectiveDeletionRequest.state == "PENDING",
            CollectiveDeletionRequest.expires_at <= now,
        ).with_for_update()).all():
            stale.state = "EXPIRED"
            record_audit_event(
                db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
                action="shared_file.delete_request.expired", resource_type="shared_file",
                resource_id=identifier, outcome=AuditOutcome.DENIED,
                event_metadata={"request_id": str(stale.id)}, request_id=str(uuid4()), commit=False,
            )
        existing = db.scalar(select(CollectiveDeletionRequest.id).where(
            CollectiveDeletionRequest.file_id == identifier,
            CollectiveDeletionRequest.state.in_(("PENDING", "AUTHORIZED")),
        ))
        if existing is not None:
            return problem(ErrorCode.UPLOAD_CONFLICT)
        row = CollectiveDeletionRequest(
            id=signed.request_id, file_id=identifier, owner_id=file.owner_id,
            canonical_payload=canonical.decode("utf-8"), payload=signed.model_dump(mode="json"),
            signature=_decode_canonical_base64url(body.signature, decoded_length=64),
            expires_at=expiry, state="PENDING", created_at=now,
        )
        db.add(row)
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.delete_request.created", resource_type="shared_file",
            resource_id=identifier, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(row.id), "policy_digest": file.policy_digest},
            request_id=str(uuid4()), commit=False,
        )
        if file.sharing_mode == "direct":
            _authorize_shared_deletion(db, file, row, now)
        db.commit()
        return JSONResponse({"request_id": str(row.id), "state": row.state,
                             "expires_at": row.expires_at.isoformat()},
                            status_code=201 if row.state == "PENDING" else 202,
                            headers={"Cache-Control": "no-store"})
    except (ValueError, PermissionError):
        db.rollback()
        return problem(ErrorCode.REQUEST_FORBIDDEN)
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.post("/deletion-requests/{request_id}/approvals", status_code=201)
def approve_shared_deletion(request_id: str, body: SignedDeleteApproval,
                            loaded=Depends(get_csrf_file_session_context), db=Depends(get_db)):
    try:
        identifier = UUID(request_id)
        if str(identifier) != request_id or body.signed_approval.request_id != identifier:
            raise ValueError("request_id_invalid")
        now = _database_now(db)
        deletion_request = db.scalar(select(CollectiveDeletionRequest).where(
            CollectiveDeletionRequest.id == identifier
        ).with_for_update())
        if (deletion_request is None or deletion_request.state != "PENDING"
                or deletion_request.expires_at <= now):
            return problem(ErrorCode.NOT_FOUND)
        file = db.scalar(select(SharedFile).where(
            SharedFile.file_id == deletion_request.file_id,
            SharedFile.status == "ACTIVE",
        ).with_for_update())
        if file is None or file.sharing_mode != "threshold":
            return problem(ErrorCode.NOT_FOUND)
        approval = body.signed_approval
        if (approval.participant_id != loaded.user.id or approval.participant_id == file.owner_id
                or approval.file_id != file.file_id or approval.revision != file.revision
                or approval.policy_digest != file.policy_digest
                or approval.expires_at != deletion_request.payload["expires_at"]
                or db.get(SharedRecipient, (file.file_id, loaded.user.id)) is None):
            return problem(ErrorCode.REQUEST_FORBIDDEN)
        _expiry(approval.expires_at, now)
        canonical = _verify_signed(db, loaded.user.id, approval.participant_signing_key_id,
                                   approval, body.signature)
        if db.scalar(select(CollectiveDeletionApproval.id).where(
            CollectiveDeletionApproval.request_id == identifier,
            CollectiveDeletionApproval.participant_id == loaded.user.id,
        )) is not None:
            return problem(ErrorCode.UPLOAD_CONFLICT)
        db.add(CollectiveDeletionApproval(
            id=uuid4(), request_id=identifier, participant_id=loaded.user.id,
            canonical_payload=canonical.decode("utf-8"), payload=approval.model_dump(mode="json"),
            signature=_decode_canonical_base64url(body.signature, decoded_length=64), created_at=now,
        ))
        db.flush()
        count = db.scalar(select(func.count()).select_from(CollectiveDeletionApproval).where(
            CollectiveDeletionApproval.request_id == identifier
        ))
        required = file.policy_payload["threshold_k"] - 1
        if count >= required:
            _authorize_shared_deletion(db, file, deletion_request, now)
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.delete.approved", resource_type="shared_file",
            resource_id=file.file_id, outcome=AuditOutcome.SUCCESS,
            event_metadata={"request_id": str(identifier), "approval_count": count,
                            "required_other_approvals": required,
                            "state": deletion_request.state},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"request_id": str(identifier), "approval_count": count,
                             "required_other_approvals": required,
                             "state": deletion_request.state},
                            status_code=202 if deletion_request.state == "AUTHORIZED" else 201,
                            headers={"Cache-Control": "no-store"})
    except (ValueError, PermissionError):
        db.rollback()
        return problem(ErrorCode.REQUEST_FORBIDDEN)
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.post("/shared-files")
async def upload_shared_file(request: Request, loaded=Depends(get_csrf_file_session_context),
                             db=Depends(get_db)):
    try:
        payload = await _shared_payload(request)
        result, status_code = _file_service(request, db).upload(loaded.user, payload)
        return JSONResponse(result, status_code=status_code, headers={"Cache-Control": "no-store"})
    except PartTooLarge:
        return problem(ErrorCode.PAYLOAD_TOO_LARGE)
    except OverflowError:
        return problem(ErrorCode.PAYLOAD_TOO_LARGE)
    except (ValueError, ValidationError, MultiPartException, HTTPException):
        return problem(ErrorCode.INVALID_UPLOAD)
    except SharedUploadError as error:
        return problem(error.code)
    except Exception:
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


def _shared_file(db, file_id, actor_id):
    file = db.scalar(select(SharedFile).where(
        SharedFile.file_id == file_id, SharedFile.status == "ACTIVE"
    ))
    if file is None:
        return None, None
    recipient = db.get(SharedRecipient, (file_id, actor_id))
    if recipient is None:
        return None, None
    return file, recipient


@router.get("/shared-files/{file_id}/metadata")
def shared_metadata(file_id: str, loaded=Depends(get_file_session_context), db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        if str(identifier) != file_id:
            raise ValueError
        file, _ = _shared_file(db, identifier, loaded.user.id)
        if file is None:
            return problem(ErrorCode.NOT_FOUND)
        _audit_read(db, loaded, file, "shared_file.metadata.read")
        db.commit()
        return JSONResponse({
            "manifest": file.manifest_payload,
            "signature": encode64(file.manifest_signature),
            "encrypted_metadata": _readable_json(file.canonical_metadata),
            "policy": file.policy_payload,
        }, headers={"Cache-Control": "no-store"})
    except (ValueError, TypeError):
        return problem(ErrorCode.INVALID_REQUEST)
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/shared-files/{file_id}/content")
def shared_content(file_id: str, request: Request, loaded=Depends(get_file_session_context),
                   db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        if str(identifier) != file_id:
            raise ValueError
        file, _ = _shared_file(db, identifier, loaded.user.id)
        if file is None:
            return problem(ErrorCode.NOT_FOUND)
        runtime = request.app.state.file_service_provider.get()
        content = runtime.storage.get(identifier)
        if hashlib.sha256(content).hexdigest() != file.manifest_payload["content_sha256"]:
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        _audit_read(db, loaded, file, "shared_file.content.read")
        db.commit()
        return Response(content, media_type="application/octet-stream", headers={
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Content-Disposition": 'attachment; filename="content.bin"',
        })
    except (ValueError, TypeError):
        return problem(ErrorCode.INVALID_REQUEST)
    except (StorageUnavailable, StoredObjectMissing, SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/shared-files/{file_id}/direct-envelope")
def direct_envelope(file_id: str, request: Request, loaded=Depends(get_file_session_context),
                    db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        if str(identifier) != file_id:
            raise ValueError
        file, recipient = _shared_file(db, identifier, loaded.user.id)
        if file is None or file.sharing_mode != "direct":
            return problem(ErrorCode.NOT_FOUND)
        envelope = _envelope_protection(request).unwrap(
            identifier, recipient.participant_id, None, recipient.protected_envelope,
        )
        if (not isinstance(envelope, bytes) or len(envelope) != 384
                or hashlib.sha256(envelope).hexdigest() != recipient.envelope_sha256):
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        _audit_read(db, loaded, file, "shared_file.direct_envelope.read")
        db.commit()
        return JSONResponse({"envelope": encode64(envelope), "rsa_key_id": str(recipient.rsa_key_id)},
                            headers={"Cache-Control": "no-store"})
    except (ValueError, TypeError):
        return problem(ErrorCode.INVALID_REQUEST)
    except (SQLAlchemyError, UploadDependencyUnavailable, KmsUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/shared-files/{file_id}/share-envelope")
def threshold_share_envelope(file_id: str, request: Request, loaded=Depends(get_file_session_context),
                             db=Depends(get_db)):
    try:
        identifier = UUID(file_id)
        if str(identifier) != file_id:
            raise ValueError
        file, recipient = _shared_file(db, identifier, loaded.user.id)
        if file is None or file.sharing_mode != "threshold":
            return problem(ErrorCode.NOT_FOUND)
        envelope = _envelope_protection(request).unwrap(
            identifier, recipient.participant_id, recipient.share_index, recipient.protected_envelope,
        )
        if (not isinstance(envelope, bytes) or len(envelope) != 384
                or hashlib.sha256(envelope).hexdigest() != recipient.envelope_sha256):
            return problem(ErrorCode.SERVICE_UNAVAILABLE)
        _audit_read(db, loaded, file, "shared_file.threshold_share.read")
        db.commit()
        return JSONResponse({
            "envelope": encode64(envelope), "rsa_key_id": str(recipient.rsa_key_id),
            "share_index": recipient.share_index, "share_commitment": recipient.share_commitment,
        }, headers={"Cache-Control": "no-store"})
    except (ValueError, TypeError):
        return problem(ErrorCode.INVALID_REQUEST)
    except (SQLAlchemyError, UploadDependencyUnavailable, KmsUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


def _display_name(db, user_id):
    user = db.get(User, user_id)
    return (user.username or user.pseudonym) if user else None


@router.get("/shared-files")
def list_shared_files(loaded=Depends(get_file_session_context), db=Depends(get_db)):
    """Active shared files in which the caller is a listed participant (owner included)."""
    try:
        rows = db.execute(select(SharedFile, SharedRecipient).join(
            SharedRecipient, SharedRecipient.file_id == SharedFile.file_id
        ).where(SharedRecipient.participant_id == loaded.user.id, SharedFile.status == "ACTIVE")
            .order_by(SharedFile.created_at)).all()
        files = [{
            "file_id": str(file.file_id), "owner_id": str(file.owner_id), "sharing_mode": file.sharing_mode,
            "threshold_k": (file.policy_payload or {}).get("threshold_k"),
            "total_n": (file.policy_payload or {}).get("total_n"),
            "share_index": recipient.share_index, "is_owner": file.owner_id == loaded.user.id,
            "owner_name": _display_name(db, file.owner_id),
        } for file, recipient in rows]
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.list", resource_type="shared_file", resource_id=None,
            outcome=AuditOutcome.SUCCESS, event_metadata={"count": len(files)},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"files": files}, headers={"Cache-Control": "no-store"})
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)


@router.get("/open-requests")
def list_open_requests(loaded=Depends(get_file_session_context), db=Depends(get_db)):
    """Pending, unexpired opening requests on threshold files the caller participates in.
    The signed request is returned so they can verify what they approve (file, revision, policy digest, initiator, expiry)."""
    try:
        now = _database_now(db)
        rows = db.execute(select(OpeningRequest, SharedFile).join(
            SharedFile, SharedFile.file_id == OpeningRequest.file_id
        ).join(SharedRecipient, SharedRecipient.file_id == SharedFile.file_id).where(
            SharedRecipient.participant_id == loaded.user.id, SharedFile.status == "ACTIVE",
            OpeningRequest.state.in_(("PENDING", "READY")), OpeningRequest.expires_at > now,
        ).order_by(OpeningRequest.created_at)).all()
        result = []
        for operation, file in rows:
            approvers = set(db.scalars(select(OpeningApproval.participant_id).where(
                OpeningApproval.request_id == operation.id)))
            result.append({
                "request_id": str(operation.id), "file_id": str(file.file_id),
                "initiator_id": str(operation.initiator_id), "state": operation.state,
                "initiator_name": _display_name(db, operation.initiator_id),
                "approval_count": len(approvers), "required": file.policy_payload["threshold_k"],
                "approved_by_me": loaded.user.id in approvers,
                "expires_at": operation.expires_at.isoformat(), "signed_request": operation.payload,
                "signature": encode64(operation.signature),
            })
        record_audit_event(
            db, actor_id=loaded.user.id, actor_label=loaded.user.pseudonym,
            action="shared_file.open_request.list", resource_type="shared_file", resource_id=None,
            outcome=AuditOutcome.SUCCESS, event_metadata={"count": len(result)},
            request_id=str(uuid4()), commit=False,
        )
        db.commit()
        return JSONResponse({"requests": result}, headers={"Cache-Control": "no-store"})
    except (SQLAlchemyError, UploadDependencyUnavailable):
        db.rollback()
        return problem(ErrorCode.SERVICE_UNAVAILABLE)
