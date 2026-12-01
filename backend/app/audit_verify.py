"""Independent audit verification (DEC6): hash chain, signed checkpoints and truncation detection.

The chain makes any change or removal of a record visible (every later hash breaks).
It cannot, on its own, detect an administrator who rewrites the whole chain or drops its tail:
signed checkpoints kept outside the application (write-once store) close that gap.

Guarantee: tamper-evident, not tamper-proof. Events after the last external checkpoint are only
protected by the chain itself.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.auth.audit import GENESIS_HASH, canonical_event_bytes, chain_hash

CHECKPOINT_DOMAIN = "ssi-audit-checkpoint-v1"


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    records: int
    last_id: int | None
    last_hash: str
    problem: str | None = None
    broken_id: int | None = None


def _event_bytes(row) -> bytes:
    return canonical_event_bytes(
        event_timestamp=row.event_timestamp, actor_id=row.actor_id, actor_label=row.actor_label,
        action=row.action, resource_type=row.resource_type, resource_id=row.resource_id,
        outcome=row.outcome, event_metadata=row.event_metadata, ip_address=row.ip_address,
        request_id=row.request_id)


def verify_chain(rows) -> ChainReport:
    """Recompute every hash in id order; report the first record that does not fit the chain."""
    previous, last_id, count = GENESIS_HASH, None, 0
    for row in rows:
        if row.prev_hash != previous:
            return ChainReport(False, count, last_id, previous,
                               "record is not linked to the previous one (deleted or inserted record)", row.id)
        if chain_hash(previous, _event_bytes(row)) != row.record_hash:
            return ChainReport(False, count, last_id, previous,
                               "record content does not match its hash (modified record)", row.id)
        previous, last_id, count = row.record_hash, row.id, count + 1
    return ChainReport(True, count, last_id, previous)


# ---- signed checkpoints ---------------------------------------------------------------------------

def _canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_checkpoint(report: ChainReport, *, chain_id: str, sequence: int, private_key) -> bytes:
    """Sign (chain, sequence, last record id, last hash, count) with ECDSA P-256 / SHA-256."""
    if not report.ok or report.last_id is None:
        raise ValueError("Only a verified, non-empty chain can be checkpointed.")
    body = {"domain": CHECKPOINT_DOMAIN, "chain_id": chain_id, "sequence": sequence,
            "last_id": report.last_id, "last_hash": report.last_hash, "records": report.records,
            "created_at": datetime.now(timezone.utc).isoformat()}
    signature = private_key.sign(_canonical(body), ec.ECDSA(hashes.SHA256()))
    return _canonical({"checkpoint": body, "signature": signature.hex()})


def verify_checkpoint(document: bytes, public_key, rows) -> str | None:
    """None if the checkpoint is authentic and the current chain still contains it, else the problem."""
    try:
        parsed = json.loads(document)
        body, signature = parsed["checkpoint"], bytes.fromhex(parsed["signature"])
        if body.get("domain") != CHECKPOINT_DOMAIN:
            return "not an audit checkpoint"
        public_key.verify(signature, _canonical(body), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return "checkpoint signature is invalid (forged or altered checkpoint)"
    except (ValueError, KeyError, TypeError):
        return "checkpoint is malformed"
    by_id = {row.id: row for row in rows}
    anchored = by_id.get(body["last_id"])
    if anchored is None:
        return f"record {body['last_id']} covered by the checkpoint is missing (truncated log)"
    if anchored.record_hash != body["last_hash"]:
        return f"record {body['last_id']} differs from the checkpoint (rewritten log)"
    if sum(1 for row in rows if row.id <= body["last_id"]) != body["records"]:
        return "number of records up to the checkpoint changed"
    return None


def generate_key_pem() -> tuple[bytes, bytes]:
    """New ECDSA P-256 checkpoint key pair as (private PKCS#8 PEM, public PEM)."""
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public
