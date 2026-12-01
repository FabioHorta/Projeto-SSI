"""Verify actual Web Crypto output against Python schemas, JCS and trusted-key signature checks."""

import base64
import json
from pathlib import Path
import subprocess
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.auth.key_router import ChallengeRequest
from app.files.crypto import RegisteredUploadCrypto
from app.files.schemas import OwnerOnlyUploadParts


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def test_web_crypto_upload_matches_python_owner_only_contract():
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        ["node", str(root / "frontend/tests/fixtures/owner-only-vector.mjs")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert result.returncode == 0, "Synthetic Web Crypto vector generation failed."
    vector = json.loads(result.stdout)
    ChallengeRequest(rsa_jwk=vector["rsa_jwk"], signing_jwk=vector["signing_jwk"])
    parts = OwnerOnlyUploadParts(
        content=decode(vector["content"]),
        encrypted_metadata=vector["encrypted_metadata"],
        manifest=vector["manifest"],
        signature=vector["signature"],
        wrapped_key=vector["wrapped_key"],
    )
    r, e = vector["rsa_jwk"], vector["signing_jwk"]
    rsa_public = rsa.RSAPublicNumbers(int.from_bytes(decode(r["e"])), int.from_bytes(decode(r["n"]))).public_key()
    signing_public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(decode(e["x"])),
        int.from_bytes(decode(e["y"])),
        ec.SECP256R1(),
    ).public_key()
    owner = UUID(vector["manifest"]["owner_id"])
    trusted = {
        (parts.manifest.rsa_key_id, "rsa-oaep"): rsa_public,
        (parts.manifest.signing_key_id, "ecdsa-signing"): signing_public,
    }

    def resolve(actor, identifier, purpose):
        return trusted.get((identifier, purpose)) if actor == owner else None

    verifier = RegisteredUploadCrypto(resolve)
    canonical = verifier.canonicalize(parts)
    assert canonical.manifest == vector["canonical_manifest"].encode("utf-8")
    assert canonical.encrypted_metadata == vector["canonical_metadata"].encode("utf-8")
    verifier.verify(owner, parts, canonical)


def test_web_crypto_direct_upload_matches_trusted_python_contract(monkeypatch):
    import hashlib
    from types import SimpleNamespace

    import pytest
    import rfc8785

    from app.auth.key_registry import validate_public_jwk
    from app.files.schemas import ErrorCode
    from app.files.sharing_schemas import SharedUploadPayload
    from app.files.sharing_service import SharedFileService, SharedUploadError

    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        ["node", str(root / "frontend/tests/fixtures/direct-sharing-vector.mjs")],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    assert result.returncode == 0, "Synthetic direct-sharing Web Crypto vector generation failed."
    vector = json.loads(result.stdout)
    submitted = vector["payload"]
    assert set(submitted) == {
        "content", "manifest", "signature", "encrypted_metadata", "policy", "recipient_envelopes",
    }
    payload = SharedUploadPayload.model_validate({**submitted, "content": decode(submitted["content"])})
    owner = payload.manifest.owner_id
    signing_key = validate_public_jwk(vector["signing_jwk"], "ecdsa-signing")
    trusted = {(owner, UUID(vector["signing_id"]), "ecdsa-signing"): signing_key}
    for participant in vector["participants"]:
        trusted[(UUID(participant["id"]), UUID(participant["rsa"]["id"]), "rsa-oaep")] = (
            validate_public_jwk(participant["rsa"]["public_jwk"], "rsa-oaep")
        )
    monkeypatch.setattr("app.files.sharing_service.resolve_public_key",
                        lambda db, actor, identifier, purpose: trusted.get((actor, identifier, purpose)))
    service = SharedFileService(db=None, kms=None, storage=None, repository=None)
    canonical, digest = service._verify_payload(SimpleNamespace(id=owner), payload)
    assert canonical == vector["canonical_manifest"].encode("utf-8")
    policy = rfc8785.dumps(payload.policy.model_dump(mode="json"))
    metadata = rfc8785.dumps(payload.encrypted_metadata.model_dump(mode="json"))
    assert policy == vector["canonical_policy"].encode("utf-8")
    assert metadata == vector["canonical_metadata"].encode("utf-8")
    assert digest == hashlib.sha256(policy).hexdigest() == payload.manifest.policy_digest
    assert hashlib.sha256(metadata).hexdigest() == payload.manifest.metadata_sha256

    for corrupted in (
        payload.model_copy(update={"content": b"x" * len(payload.content)}),
        payload.model_copy(update={"signature": "A" * 86}),
        payload.model_copy(update={"manifest": payload.manifest.model_copy(update={"policy_digest": "0" * 64})}),
    ):
        with pytest.raises(SharedUploadError) as rejected:
            service._verify_payload(SimpleNamespace(id=owner), corrupted)
        assert rejected.value.code in {ErrorCode.INVALID_UPLOAD, ErrorCode.REQUEST_FORBIDDEN}
