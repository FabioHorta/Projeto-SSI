"""Backend round trips with real crypto/SQL persistence and explicit test-only KMS/S3 doubles."""

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from uuid import uuid4

import pytest
from app.files.sharing_models import SharedFile
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth.key_models import RegisteredKey
from app.auth.key_registry import encode64, resolve_public_key
from app.files.crypto import RegisteredUploadCrypto
from app.files.interfaces import FileServiceError
from app.files.persistence_models import EncryptedFile, UploadOperation
from app.files.permissions import ResourceNotAccessible
from app.files.repository import SqlUploadRepository
from app.files.schemas import OwnerOnlyUploadParts
from app.files.service import OwnerFileService, ExistingKeyWrapping
from app.files.upload_ports import UploadDependencyUnavailable
from app.kms import KmsUnavailable
from app.models import User, AuthType
from app.storage import StoredObjectMissing, StorageConflict


class TestKms:
    __test__ = False

    def __init__(self):
        self.key = AESGCM.generate_key(bit_length=256)

    def wrap(self, identifier, value):
        nonce = os.urandom(12)
        return "vault:v1:" + base64.b64encode(nonce + AESGCM(self.key).encrypt(nonce, value, identifier.bytes)).decode(
            "ascii"
        )

    def unwrap(self, identifier, envelope):
        raw = base64.b64decode(envelope.split(":")[2])
        return AESGCM(self.key).decrypt(raw[:12], raw[12:], identifier.bytes)


class TestStorage:
    __test__ = False

    def __init__(self):
        self.objects = {}

    def get(self, identifier):
        if identifier not in self.objects:
            raise StoredObjectMissing()
        return self.objects[identifier]

    def put(self, identifier, value):
        if identifier in self.objects:
            raise StorageConflict()
        self.objects[identifier] = value


@pytest.fixture
def flow():
    engine = create_engine("sqlite://")
    for model in (User, RegisteredKey, EncryptedFile, UploadOperation, SharedFile):
        model.__table__.create(engine)
    sessions = sessionmaker(engine, expire_on_commit=False)
    owner, rid, sid, file_id = uuid4(), uuid4(), uuid4(), uuid4()
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signing = ec.generate_private_key(ec.SECP256R1())
    rp, sp = private.public_key().public_numbers(), signing.public_key().public_numbers()
    rsa_jwk = {"kty": "RSA", "n": encode64(rp.n.to_bytes(384, "big")), "e": "AQAB"}
    ec_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": encode64(sp.x.to_bytes(32, "big")),
        "y": encode64(sp.y.to_bytes(32, "big")),
    }
    with sessions.begin() as db:
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="synthetic-owner"))
        db.flush()
        for identifier, purpose, jwk in ((rid, "rsa-oaep", rsa_jwk), (sid, "ecdsa-signing", ec_jwk)):
            db.add(
                RegisteredKey(
                    id=identifier,
                    owner_id=owner,
                    purpose=purpose,
                    public_jwk=jwk,
                    fingerprint=hashlib.sha256(rfc8785.dumps(jwk)).hexdigest(),
                    status="active",
                    created_at=datetime.now(timezone.utc),
                )
            )
    dek, nonce, meta_nonce = os.urandom(32), os.urandom(12), os.urandom(12)
    plaintext = b"synthetic backend integration bytes"

    def aad(purpose):
        return rfc8785.dumps({"file_id": str(file_id), "revision": 1, "format_version": 1, "purpose": purpose})

    content = AESGCM(dek).encrypt(nonce, plaintext, aad("content"))
    metadata = {
        "format_version": 1,
        "nonce": encode64(meta_nonce),
        "ciphertext": encode64(
            AESGCM(dek).encrypt(
                meta_nonce, rfc8785.dumps({"filename": "synthetic.txt", "mime": "text/plain"}), aad("metadata")
            )
        ),
    }
    wrapper = private.public_key().encrypt(
        dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    manifest = {
        "format_version": 1,
        "file_id": str(file_id),
        "revision": 1,
        "sharing_mode": "owner_only",
        "owner_id": str(owner),
        "encryption_algorithm": "AES-256-GCM",
        "content_nonce": encode64(nonce),
        "metadata_nonce": encode64(meta_nonce),
        "content_sha256": hashlib.sha256(content).hexdigest(),
        "metadata_sha256": hashlib.sha256(rfc8785.dumps(metadata)).hexdigest(),
        "wrapped_key_sha256": hashlib.sha256(wrapper).hexdigest(),
        "rsa_key_id": str(rid),
        "signing_key_id": str(sid),
    }
    r, s = utils.decode_dss_signature(signing.sign(rfc8785.dumps(manifest), ec.ECDSA(hashes.SHA256())))
    parts = OwnerOnlyUploadParts(
        content=content,
        encrypted_metadata=metadata,
        manifest=manifest,
        signature=encode64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
        wrapped_key=encode64(wrapper),
    )
    events, reads = [], []
    repo = SqlUploadRepository(
        sessions,
        lease_seconds=60,
        max_pending=4,
        max_active=10,
        audit_writer=lambda db, **event: events.append(event),
        clock=lambda db: datetime.now(timezone.utc),
    )

    def resolve(owner_id, key_id, purpose):
        with sessions() as db:
            return resolve_public_key(db, owner_id, key_id, purpose)

    storage, kms = TestStorage(), TestKms()
    service = OwnerFileService(
        repository=repo,
        crypto=RegisteredUploadCrypto(resolve),
        storage=storage,
        kms=kms,
        read_audit=lambda *event: reads.append(event),
    )
    yield owner, parts, service, private, plaintext, aad, events, reads, sessions
    engine.dispose()


def test_persistent_upload_read_and_decryption_with_real_registered_keys(flow):
    owner, parts, service, private, plaintext, aad, events, reads, sessions = flow
    operation = uuid4()
    result = service.upload(owner, operation, parts)
    assert result.file.status == "ACTIVE"
    assert service.upload(owner, operation, parts).file.id == result.file.id
    assert len(events) == 1
    metadata = service.get_metadata(owner, result.file)
    raw_wrapper = base64.urlsafe_b64decode(metadata.wrapped_key)
    dek = private.decrypt(
        raw_wrapper, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    content = service.get_content(owner, result.file)
    nonce = base64.urlsafe_b64decode(metadata.manifest.content_nonce)
    assert AESGCM(dek).decrypt(nonce, content, aad("content")) == plaintext
    envelope = metadata.encrypted_metadata
    decoded = base64.urlsafe_b64decode(envelope.ciphertext + "=" * (-len(envelope.ciphertext) % 4))
    recovered_metadata = AESGCM(dek).decrypt(base64.urlsafe_b64decode(envelope.nonce), decoded, aad("metadata"))
    assert json.loads(recovered_metadata)["filename"] == "synthetic.txt"
    assert len(reads) == 2
    assert service.get_file(uuid4(), result.file.id) is None
    with pytest.raises(ResourceNotAccessible):
        service.get_content(uuid4(), result.file)


@pytest.mark.parametrize("failure", ["storage-tamper", "kms", "audit", "revoked-key"])
def test_reads_fail_closed(flow, failure):
    owner, parts, service, _, _, _, _, _, sessions = flow
    result = service.upload(owner, uuid4(), parts)
    if failure == "storage-tamper":
        service.storage.objects[result.file.id] = b"x" * len(parts.content)
    if failure == "kms":

        def unavailable(*args):
            raise KmsUnavailable()

        service.kms.unwrap = unavailable
    if failure == "audit":

        def unavailable(*args):
            raise FileServiceError("SERVICE_UNAVAILABLE")

        service.read_audit = unavailable
    if failure == "revoked-key":
        with sessions.begin() as db:
            db.get(RegisteredKey, parts.manifest.signing_key_id).status = "revoked"
    with pytest.raises(FileServiceError):
        service.get_content(owner, result.file)


def test_metadata_read_does_not_fetch_ciphertext_but_content_read_still_verifies_it(flow):
    owner, parts, service, _, _, _, _, _, _ = flow
    result = service.upload(owner, uuid4(), parts)
    service.storage.objects[result.file.id] = b"x" * len(parts.content)

    def forbidden(identifier):
        raise AssertionError("metadata reads must not fetch ciphertext")

    tampered_get, service.storage.get = service.storage.get, forbidden
    assert service.get_metadata(owner, result.file).manifest.file_id == result.file.id
    service.storage.get = tampered_get
    with pytest.raises(FileServiceError):
        service.get_content(owner, result.file)


@pytest.mark.parametrize("column", ["canonical_metadata", "canonical_manifest", "signature", "protected_envelope"])
def test_metadata_read_rejects_tampered_stored_artifacts(flow, column):
    owner, parts, service, _, _, _, _, _, sessions = flow
    result = service.upload(owner, uuid4(), parts)
    with sessions.begin() as db:
        row = db.get(EncryptedFile, result.file.id)
        if column == "canonical_metadata":
            row.canonical_metadata = row.canonical_metadata.replace(b'"format_version":1', b'"format_version":1 ')
        elif column == "canonical_manifest":
            row.canonical_manifest = row.canonical_manifest.replace(b'"sharing_mode"', b' "sharing_mode"')
        elif column == "signature":
            row.signature = bytes(64)
        else:
            row.protected_envelope = service.kms.wrap(result.file.id, b"\x00" * 384)
    with pytest.raises(FileServiceError):
        service.get_metadata(owner, result.file)


def test_missing_preprovisioned_ke_leaves_upload_pending(flow):
    owner, parts, service, _, _, _, events, _, _ = flow

    def missing(*args):
        raise KmsUnavailable()

    service.kms.wrap = missing
    assert service.upload(owner, uuid4(), parts).file is None
    assert service.list_files(owner, limit=10).items == []
    assert events == []


def test_wrapping_never_calls_kms_without_live_reservation():
    from unittest.mock import Mock

    repo, kms = Mock(spec=["assert_live"]), Mock()
    repo.assert_live.side_effect = UploadDependencyUnavailable()
    with pytest.raises(UploadDependencyUnavailable):
        ExistingKeyWrapping(repo, kms).protect(Mock(), b"x" * 384)
    kms.wrap.assert_not_called()
