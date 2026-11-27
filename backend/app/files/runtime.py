"""Lazy restricted runtime assembly; no service connections or secret reads at import time."""

import json
from pathlib import Path
from threading import Lock
from uuid import uuid4

from app.auth.audit import record_audit_event
from app.auth.key_registry import resolve_public_key
from app.kms import TransitKms
from app.kms_workloads import AppRoleSession
from app.models import AuditOutcome
from app.storage import create_storage
from .crypto import RegisteredUploadCrypto
from .interfaces import FileServiceError
from .permissions import require_file_read
from .repository import SqlUploadRepository
from .schemas import ErrorCode
from .service import OwnerFileService


def load_workload_profile(path, policy):
    """Read one protected AppRole profile and require exactly the expected workload policy."""

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate profile key")
            result[key] = value
        return result

    with Path(path).open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Runtime profile too large")
    profile = json.loads(raw, object_pairs_hook=unique)
    if (
        not isinstance(profile, dict)
        or set(profile) != {"role_id", "secret_id", "secret_id_accessor", "policy", "max_ttl"}
        or profile["policy"] != policy
        or type(profile["max_ttl"]) is not int
        or not 0 < profile["max_ttl"] <= 3600
    ):
        raise ValueError("A workload profile for the expected policy is required")
    return profile


class FileServiceProvider:
    def __init__(self, settings, session_factory):
        self.settings, self.sessions = settings, session_factory
        self._service, self._lock = None, Lock()

    def get(self):
        if not self.settings.file_service_enabled:
            raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE)
        with self._lock:
            if self._service is None:
                try:
                    self._service = self._build()
                except Exception:
                    raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None
        return self._service

    def _build(self):
        s = self.settings
        repo = SqlUploadRepository(
            self.sessions,
            lease_seconds=s.upload_lease_seconds,
            max_pending=s.upload_max_pending,
            max_active=s.upload_max_active,
        )
        profile = load_workload_profile(s.kms_runtime_profile, "cloud-kms-runtime")
        session = AppRoleSession(
            endpoint=s.kms_endpoint,
            ca_file=s.kms_ca_file,
            role_id=profile["role_id"],
            secret_id=profile["secret_id"],
            policy=profile["policy"],
            max_ttl=profile["max_ttl"],
        )
        kms = TransitKms(endpoint=s.kms_endpoint, ca_file=s.kms_ca_file, token_provider=session.get_token)
        storage = create_storage(
            endpoint=s.minio_endpoint,
            bucket=s.minio_bucket,
            access_key=s.minio_access_key,
            secret_key=s.minio_secret_key.get_secret_value(),
            ca_bundle=str(s.minio_ca_bundle),
        )

        def key(owner, identifier, purpose):
            with self.sessions() as db:
                return resolve_public_key(db, owner, identifier, purpose)

        def audit(owner, identifier, action):
            try:
                with self.sessions.begin() as db:
                    require_file_read(repo.get_file(owner, identifier), owner)
                    record_audit_event(
                        db,
                        actor_id=owner,
                        actor_label=None,
                        action=action,
                        resource_type="encrypted_file",
                        resource_id=identifier,
                        outcome=AuditOutcome.SUCCESS,
                        request_id=str(uuid4()),
                        commit=False,
                    )
            except Exception:
                raise FileServiceError(ErrorCode.SERVICE_UNAVAILABLE) from None

        return OwnerFileService(
            repository=repo, crypto=RegisteredUploadCrypto(key), storage=storage, kms=kms, read_audit=audit
        )
