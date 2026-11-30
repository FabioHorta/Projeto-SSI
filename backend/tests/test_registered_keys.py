from uuid import uuid4
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from app.auth.key_registry import validate_public_jwk, encode64


@pytest.fixture
def jwks():
    r = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key().public_numbers()
    e = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return (
        {"kty": "RSA", "n": encode64(r.n.to_bytes(384, "big")), "e": "AQAB"},
        {"kty": "EC", "crv": "P-256", "x": encode64(e.x.to_bytes(32, "big")), "y": encode64(e.y.to_bytes(32, "big"))},
    )


def test_real_public_keys(jwks):
    assert validate_public_jwk(jwks[0], "rsa-oaep").key_size == 3072
    assert validate_public_jwk(jwks[1], "ecdsa-signing").key_size == 256


@pytest.mark.parametrize("field,value", [("d", "AA"), ("alg", "RSA-OAEP"), ("n", "AA"), ("e", "AQAB=")])
def test_reject_invalid_rsa(jwks, field, value):
    with pytest.raises(ValueError):
        validate_public_jwk({**jwks[0], field: value}, "rsa-oaep")


@pytest.mark.parametrize("field,value", [("d", "AA"), ("x", "A" * 43), ("crv", "P-384"), ("y", "AA")])
def test_reject_invalid_ec(jwks, field, value):
    with pytest.raises(ValueError):
        validate_public_jwk({**jwks[1], field: value}, "ecdsa-signing")


@pytest.fixture
def registry(jwks):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.models import User, AuthType
    from app.auth.key_models import RegisteredKey, KeyRegistrationChallenge
    from app.auth.key_registry import KeyRegistry

    engine = create_engine("sqlite://")
    for table in [User.__table__, RegisteredKey.__table__, KeyRegistrationChallenge.__table__]:
        table.create(engine)
    with Session(engine) as db:
        owner = uuid4()
        db.add(User(id=owner, auth_type=AuthType.PSEUDONYM, pseudonym="synthetic"))
        db.commit()
        yield KeyRegistry(db, audit=lambda *a, **k: None), owner


def _challenge_with_proof(registry, jwks):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import utils
    from app.files.schemas import _decode_canonical_base64url

    private = ec.generate_private_key(ec.SECP256R1())
    p = private.public_key().public_numbers()
    ej = {"kty": "EC", "crv": "P-256", "x": encode64(p.x.to_bytes(32, "big")), "y": encode64(p.y.to_bytes(32, "big"))}
    service, owner = registry
    response = service.challenge(owner, "s" * 64, jwks[0], ej)
    raw = _decode_canonical_base64url(response["association"])
    r, s = utils.decode_dss_signature(private.sign(raw, ec.ECDSA(hashes.SHA256())))
    return response, encode64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def test_registration_replay_and_old_versions(registry, jwks):
    from app.auth.key_registry import resolve_public_key, KeyRegistrationRejected

    service, owner = registry
    first, proof = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, first["challenge_id"], proof)
    assert resolve_public_key(service.db, owner, first["rsa_key_id"], "rsa-oaep").key_size == 3072
    assert resolve_public_key(service.db, uuid4(), first["rsa_key_id"], "rsa-oaep") is None
    assert resolve_public_key(service.db, owner, first["rsa_key_id"], "ecdsa-signing") is None
    with pytest.raises(KeyRegistrationRejected):
        service.register(owner, "s" * 64, first["challenge_id"], proof)
    second, proof2 = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, second["challenge_id"], proof2)
    assert resolve_public_key(service.db, owner, first["rsa_key_id"], "rsa-oaep")


@pytest.mark.parametrize("bad", ["owner", "session", "proof", "expiry"])
def test_registration_binding(registry, jwks, bad):
    from datetime import datetime, timedelta, timezone
    from app.auth.key_registry import KeyRegistrationRejected
    from app.auth.key_models import KeyRegistrationChallenge

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    if bad == "expiry":
        service.db.get(KeyRegistrationChallenge, response["challenge_id"]).expires_at = datetime.now(
            timezone.utc
        ) - timedelta(seconds=1)
        service.db.commit()
    with pytest.raises(KeyRegistrationRejected):
        service.register(
            uuid4() if bad == "owner" else owner,
            "x" * 64 if bad == "session" else "s" * 64,
            response["challenge_id"],
            encode64(b"x" * 64) if bad == "proof" else proof,
        )


def test_challenge_quota(registry, jwks):
    from app.auth.key_registry import KeyRegistrationLimit

    service, owner = registry
    for _ in range(4):
        service.challenge(owner, "s" * 64, *jwks)
    with pytest.raises(KeyRegistrationLimit):
        service.challenge(owner, "s" * 64, *jwks)


def test_audit_failure_rolls_back_pair_and_consumption(registry, jwks):
    from sqlalchemy import select, func
    from sqlalchemy.exc import OperationalError
    from app.auth.key_models import RegisteredKey, KeyRegistrationChallenge
    from app.files.upload_ports import UploadDependencyUnavailable

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)

    def fail_audit(*args, **kwargs):
        assert kwargs["commit"] is False
        raise OperationalError("synthetic", {}, Exception())

    service.audit = fail_audit
    with pytest.raises(UploadDependencyUnavailable):
        service.register(owner, "s" * 64, response["challenge_id"], proof)
    assert service.db.scalar(select(func.count()).select_from(RegisteredKey)) == 0
    assert service.db.get(KeyRegistrationChallenge, response["challenge_id"]).consumed_at is None


def test_revoked_key_not_resolved(registry, jwks):
    from app.auth.key_models import RegisteredKey
    from app.auth.key_registry import resolve_public_key

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, response["challenge_id"], proof)
    service.db.get(RegisteredKey, response["rsa_key_id"]).status = "revoked"
    service.db.commit()
    assert resolve_public_key(service.db, owner, response["rsa_key_id"], "rsa-oaep") is None


@pytest.mark.parametrize(
    "purpose,field", [("rsa-oaep", "n"), ("rsa-oaep", "e"), ("ecdsa-signing", "x"), ("ecdsa-signing", "y")]
)
def test_huge_key_rejected_before_decode(jwks, monkeypatch, purpose, field):
    import app.auth.key_registry as module

    jwk = dict(jwks[0 if purpose == "rsa-oaep" else 1])
    jwk[field] = "A" * 1000000

    def forbidden(*args, **kwargs):
        pytest.fail("oversized input reached decoder")

    monkeypatch.setattr(module, "_decode_canonical_base64url", forbidden)
    with pytest.raises(ValueError):
        validate_public_jwk(jwk, purpose)


def test_expired_challenges_are_purged(registry, jwks):
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select, func
    from app.auth.key_models import KeyRegistrationChallenge

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, response["challenge_id"], proof)
    row = service.db.get(KeyRegistrationChallenge, response["challenge_id"])
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    service.db.commit()
    service.challenge(owner, "s" * 64, *jwks)
    assert service.db.scalar(select(func.count()).select_from(KeyRegistrationChallenge)) == 1


def test_huge_proof_rejected_before_database_or_decode(monkeypatch):
    from app.auth.key_registry import KeyRegistry, KeyRegistrationRejected
    import app.auth.key_registry as module

    def forbidden(*args, **kwargs):
        pytest.fail("oversized proof reached decoder")

    monkeypatch.setattr(module, "_decode_canonical_base64url", forbidden)
    with pytest.raises(KeyRegistrationRejected):
        KeyRegistry(None).register(uuid4(), "s" * 64, uuid4(), "A" * 1000000)


def test_deactivated_owner_cannot_create_challenge(registry, jwks):
    from app.models import User
    from app.auth.key_registry import KeyRegistrationRejected

    service, owner = registry
    service.db.get(User, owner).is_active = False
    service.db.commit()
    with pytest.raises(KeyRegistrationRejected):
        service.challenge(owner, "s" * 64, *jwks)


@pytest.mark.parametrize("corruption", ["private", "missing", "owner"])
def test_corrupt_persisted_association_unavailable(registry, jwks, corruption):
    import copy
    import rfc8785
    from app.auth.key_models import KeyRegistrationChallenge
    from app.files.upload_ports import UploadDependencyUnavailable

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    row = service.db.get(KeyRegistrationChallenge, response["challenge_id"])
    payload = copy.deepcopy(row.state_payload)
    if corruption == "private":
        payload["keys"][0]["public_jwk"]["d"] = "AA"
    if corruption == "missing":
        del payload["keys"]
    if corruption == "owner":
        payload["owner_id"] = str(uuid4())
    row.state_payload = payload
    row.canonical_payload = rfc8785.dumps(payload).decode()
    service.db.commit()
    with pytest.raises(UploadDependencyUnavailable):
        service.register(owner, "s" * 64, response["challenge_id"], proof)


def test_corrupt_key_fingerprint_unavailable(registry, jwks):
    from app.auth.key_models import RegisteredKey
    from app.auth.key_registry import resolve_public_key
    from app.files.upload_ports import UploadDependencyUnavailable

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, response["challenge_id"], proof)
    service.db.get(RegisteredKey, response["rsa_key_id"]).fingerprint = "0" * 64
    service.db.commit()
    with pytest.raises(UploadDependencyUnavailable):
        resolve_public_key(service.db, owner, response["rsa_key_id"], "rsa-oaep")


def test_owner_lookup_recovers_committed_registration_without_replaying(registry, jwks):
    from app.auth.key_registry import read_registered_key

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    result = service.register(owner, "s" * 64, response["challenge_id"], proof)
    row = read_registered_key(service.db, owner, response["rsa_key_id"])
    assert set(row) == {"id", "purpose", "public_jwk", "fingerprint"}
    assert row["id"] == result["rsa_key_id"]
    assert row["public_jwk"] == jwks[0]
    assert read_registered_key(service.db, uuid4(), response["rsa_key_id"]) is None
    assert read_registered_key(service.db, owner, uuid4()) is None


def test_owner_lookup_rejects_revoked_and_corrupt_keys(registry, jwks):
    from app.auth.key_registry import read_registered_key
    from app.auth.key_models import RegisteredKey
    from app.files.upload_ports import UploadDependencyUnavailable

    service, owner = registry
    response, proof = _challenge_with_proof(registry, jwks)
    service.register(owner, "s" * 64, response["challenge_id"], proof)
    row = service.db.get(RegisteredKey, response["rsa_key_id"])
    row.fingerprint = "0" * 64
    service.db.commit()
    with pytest.raises(UploadDependencyUnavailable):
        read_registered_key(service.db, owner, row.id)
    row.status = "revoked"
    service.db.commit()
    assert read_registered_key(service.db, owner, row.id) is None


def test_key_lookup_route_has_no_store_for_success_denial_and_auth_failure(monkeypatch):
    from types import SimpleNamespace
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.db import get_db
    from app.auth.session_dependencies import get_session_context
    from app.auth import key_router
    from app.files.upload_ports import UploadDependencyUnavailable

    application = create_app()
    owner, key_id = uuid4(), uuid4()
    application.dependency_overrides[get_db] = lambda: None
    application.dependency_overrides[get_session_context] = lambda: SimpleNamespace(user=SimpleNamespace(id=owner))
    monkeypatch.setattr(key_router, "read_registered_key", lambda db, who, identifier: {"id": str(identifier)})
    with TestClient(application) as client:
        assert client.get("/auth/keys/" + str(key_id)).headers["Cache-Control"] == "no-store"
        result = client.get("/auth/keys/not-a-uuid")
        assert result.status_code == 404 and result.headers["Cache-Control"] == "no-store"
        monkeypatch.setattr(key_router, "read_registered_key", lambda *args: None)
        assert client.get("/auth/keys/" + str(key_id)).status_code == 404

        def unavailable(*args):
            raise UploadDependencyUnavailable()

        monkeypatch.setattr(key_router, "read_registered_key", unavailable)
        result = client.get("/auth/keys/" + str(key_id))
        assert result.status_code == 503 and result.headers["Cache-Control"] == "no-store"

        def unauthenticated():
            raise HTTPException(401, "Not authenticated.")

        application.dependency_overrides[get_session_context] = unauthenticated
        result = client.get("/auth/keys/" + str(key_id))
        assert result.status_code == 401 and result.headers["Cache-Control"] == "no-store"
