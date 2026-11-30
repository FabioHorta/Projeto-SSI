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
