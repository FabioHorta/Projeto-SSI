"""Provisional audit event writer pending the team's final audit contract."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from app.models import AuditLog, AuditOutcome


_GENESIS_HASH = "0" * 64
GENESIS_HASH = _GENESIS_HASH
_ADVISORY_LOCK_ID = 0x41554449544C4F47


def canonical_event_bytes(*, event_timestamp, actor_id, actor_label, action, resource_type,
                          resource_id, outcome, event_metadata, ip_address, request_id) -> bytes:
    """Deterministic bytes hashed for one event; shared by the writer and the verifier."""
    canonical_event = {
        "event_timestamp": event_timestamp.astimezone(timezone.utc).isoformat(),
        "actor_id": str(actor_id) if actor_id is not None else None,
        "actor_label": actor_label,
        "action": action,
        "resource_type": resource_type,
        "resource_id": str(resource_id) if resource_id is not None else None,
        "outcome": getattr(outcome, "value", outcome),
        "metadata": event_metadata,
        "ip_address": str(ip_address) if ip_address is not None else None,
        "request_id": request_id,
    }
    return json.dumps(canonical_event, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def chain_hash(previous_hash: str, event_bytes: bytes) -> str:
    """H_i = SHA-256(H_{i-1} || R_i)."""
    return hashlib.sha256(bytes.fromhex(previous_hash) + event_bytes).hexdigest()


def record_audit_event(
    db: Session,
    *,
    actor_id: UUID | None,
    actor_label: str | None,
    action: str,
    resource_type: str,
    resource_id: UUID | None,
    outcome: AuditOutcome,
    event_metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    request_id: str | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append one event using the current model fields and provisional hash format.

    This simple serialization and advisory-lock strategy is not the final chain
    contract. Replace it when the team's audit format and verification rules are set.
    """
    event_timestamp = datetime.now(timezone.utc)
    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"),
        {"lock_id": _ADVISORY_LOCK_ID},
    )
    previous_hash = db.scalar(
        select(AuditLog.record_hash).order_by(desc(AuditLog.id)).limit(1)
    ) or _GENESIS_HASH

    serialized_event = canonical_event_bytes(
        event_timestamp=event_timestamp, actor_id=actor_id, actor_label=actor_label, action=action,
        resource_type=resource_type, resource_id=resource_id, outcome=outcome,
        event_metadata=event_metadata, ip_address=ip_address, request_id=request_id)
    record_hash = chain_hash(previous_hash, serialized_event)

    entry = AuditLog(
        event_timestamp=event_timestamp,
        actor_id=actor_id,
        actor_label=actor_label,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        event_metadata=event_metadata,
        prev_hash=previous_hash,
        record_hash=record_hash,
        ip_address=ip_address,
        request_id=request_id,
    )
    db.add(entry)
    if commit:
        db.commit()
    else:
        db.flush()
    return entry
