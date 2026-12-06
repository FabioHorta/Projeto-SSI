"""Recheck persisted owner authorization before an irreversible deletion step."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import rfc8785
from cryptography.exceptions import InvalidSignature

from app.auth.key_registry import verify_raw_signature
from .schemas import OwnerDeletionRequest


def verify_owner_deletion_proof(*, canonical, signature, owner_id, file_id, revision,
                                manifest, accepted_at, resolve_key):
    try:
        if not isinstance(canonical, bytes) or not isinstance(signature, bytes):
            return False
        request = OwnerDeletionRequest.model_validate(json.loads(canonical))
        if rfc8785.dumps(request.model_dump(mode="json")) != canonical:
            return False
        if (request.owner_id != owner_id or request.file_id != file_id
                or request.revision != revision
                or not isinstance(manifest, bytes)
                or request.file_manifest_sha256 != hashlib.sha256(manifest).hexdigest()):
            return False
        if accepted_at.tzinfo is None:
            accepted_at = accepted_at.replace(tzinfo=timezone.utc)
        expiry = datetime.fromisoformat(request.expires_at)
        if not accepted_at < expiry <= accepted_at + timedelta(minutes=5):
            return False
        key = resolve_key(owner_id, request.signing_key_id)
        if key is None:
            return False
        verify_raw_signature(key, signature, canonical)
        return True
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False
