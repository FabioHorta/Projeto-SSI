import hashlib
from uuid import uuid4
import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from app.auth.key_registry import encode64
from app.files.crypto import RegisteredUploadCrypto
from app.files.schemas import OwnerOnlyUploadParts
from app.files.upload_ports import UploadVerificationRejected, UploadDependencyUnavailable, CanonicalParts


@pytest.fixture
def upload():
    owner, rid, sid = uuid4(), uuid4(), uuid4()
    signing = ec.generate_private_key(ec.SECP256R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
    metadata = {"format_version": 1, "nonce": encode64(b"m" * 12), "ciphertext": encode64(b"c" * 16)}
    manifest = {
        "format_version": 1,
        "file_id": str(uuid4()),
        "revision": 1,
        "sharing_mode": "owner_only",
        "owner_id": str(owner),
        "encryption_algorithm": "AES-256-GCM",
        "content_nonce": encode64(b"n" * 12),
        "metadata_nonce": metadata["nonce"],
        "content_sha256": hashlib.sha256(b"c" * 16).hexdigest(),
        "metadata_sha256": hashlib.sha256(rfc8785.dumps(metadata)).hexdigest(),
        "wrapped_key_sha256": hashlib.sha256(b"w" * 384).hexdigest(),
        "rsa_key_id": str(rid),
        "signing_key_id": str(sid),
    }
    r, s = utils.decode_dss_signature(signing.sign(rfc8785.dumps(manifest), ec.ECDSA(hashes.SHA256())))
    parts = OwnerOnlyUploadParts(
        content=b"c" * 16,
        encrypted_metadata=metadata,
        manifest=manifest,
        signature=encode64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
        wrapped_key=encode64(b"w" * 384),
    )

    def resolver(o, k, p):
        if o != owner:
            return None
        return {(rid, "rsa-oaep"): rsa_key, (sid, "ecdsa-signing"): signing.public_key()}.get((k, p))

    return owner, parts, RegisteredUploadCrypto(resolver)


def test_real_upload_signature(upload):
    owner, parts, crypto = upload
    crypto.verify(owner, parts, crypto.canonicalize(parts))


@pytest.mark.parametrize("mutation", ["owner", "content", "signature", "wrapper", "metadata", "canonical", "version"])
def test_reject_changed_context(upload, mutation):
    owner, parts, crypto = upload
    canonical = crypto.canonicalize(parts)
    if mutation == "owner":
        owner = uuid4()
    if mutation == "content":
        parts = parts.model_copy(update={"content": b"x" * 16})
    if mutation == "signature":
        parts = parts.model_copy(update={"signature": encode64(b"x" * 64)})
    if mutation == "wrapper":
        parts = parts.model_copy(update={"wrapped_key": encode64(b"x" * 384)})
    if mutation == "metadata":
        parts = parts.model_copy(
            update={
                "encrypted_metadata": parts.encrypted_metadata.model_copy(update={"ciphertext": encode64(b"x" * 16)})
            }
        )
    if mutation == "canonical":
        canonical = CanonicalParts(b"{}", canonical.encrypted_metadata)
    if mutation == "version":
        parts = parts.model_copy(update={"manifest": parts.manifest.model_copy(update={"signing_key_id": uuid4()})})
    with pytest.raises(UploadVerificationRejected):
        crypto.verify(owner, parts, canonical if mutation == "canonical" else crypto.canonicalize(parts))


def test_dependency_failure_preserved(upload):
    owner, parts, crypto = upload

    def unavailable(*args):
        raise UploadDependencyUnavailable()

    crypto = RegisteredUploadCrypto(unavailable)
    with pytest.raises(UploadDependencyUnavailable):
        crypto.verify(owner, parts, crypto.canonicalize(parts))
