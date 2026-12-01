"""Integration tests for the /auth routers against a separate *_test database."""

import threading
import uuid
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.auth.rate_limit import login_rate_limiter, registration_rate_limiter
from app.auth.key_models import AnonymousInvitation, AnonymousLoginChallenge, RegisteredKey
from app.auth.key_registry import encode64
from app.auth.tokens import JWT_ALGORITHM, JWT_ISSUER, create_access_token
from app.config import settings
from app.db import get_db
from app.main import create_app
from app.models import AuditLog, Base, User

PW = "Exemplo-Sintetico-123!"
CLIENT_ADDR = ("203.0.113.10", 50000)
GENERIC_401 = {"detail": "Credenciais inválidas."}


def _test_url():
    import os

    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        return make_url(url)
    return make_url(settings.database_url).set(database=f"{settings.postgres_db}_test")


@pytest.fixture(scope="module")
def prototype_application():
    previous = settings.allow_password_prototype
    try:
        settings.allow_password_prototype = True
        application = create_app()
    finally:
        settings.allow_password_prototype = previous
    return application


@pytest.fixture(scope="session")
def engine():
    url = _test_url()
    assert url.database.endswith("_test"), "refusing to run outside a *_test database"
    eng = create_engine(url)
    try:
        eng.connect().close()
    except OperationalError:
        pytest.fail(f"Test database unavailable ({url.database}). Create it first.", pytrace=False)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(engine):
    return sessionmaker(bind=engine, autoflush=False)


@pytest.fixture(autouse=True)
def clean_state(engine):
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE TABLE {names} RESTART IDENTITY CASCADE"))
    login_rate_limiter._per_identity.buckets.clear()
    login_rate_limiter._per_ip.buckets.clear()
    registration_rate_limiter._attempts.buckets.clear()


@pytest.fixture
def client(session_factory, prototype_application):
    app = prototype_application
    def override():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override
    with TestClient(app, client=CLIENT_ADDR) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def uname(prefix="t"):
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def register(client, name, password=PW, **extra):
    return client.post("/auth/register", json={"pseudonym": name, "password": password, **extra})


def login(client, name, password=PW, **extra):
    return client.post("/auth/login", data={"username": name, "password": password, **extra})


def make_user(client):
    name = uname()
    assert register(client, name).status_code == 201
    return name


def set_inactive(session_factory, name):
    with session_factory() as session:
        user = session.scalar(select(User).where(func.lower(User.pseudonym) == name.lower()))
        user.is_active = False
        session.commit()


def forge(overrides=None, key=None, drop=()):
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(uuid.uuid4()),
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    claims.update(overrides or {})
    for claim in drop:
        claims.pop(claim, None)
    return jwt.encode(
        claims,
        key or settings.jwt_secret_key.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def audit_count(session_factory):
    with session_factory() as session:
        return session.scalar(select(func.count()).select_from(AuditLog))


def _anonymous_key_material():
    rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    rsa_numbers = rsa_private.public_key().public_numbers()
    signing_private = ec.generate_private_key(ec.SECP256R1())
    signing_numbers = signing_private.public_key().public_numbers()
    rsa_jwk = {"kty": "RSA", "n": encode64(rsa_numbers.n.to_bytes(384, "big")), "e": "AQAB"}
    signing_jwk = {"kty": "EC", "crv": "P-256",
                   "x": encode64(signing_numbers.x.to_bytes(32, "big")),
                   "y": encode64(signing_numbers.y.to_bytes(32, "big"))}
    return rsa_jwk, signing_jwk, signing_private


def _anonymous_challenge(client, session_factory, rsa_jwk, signing_jwk):
    token = secrets.token_urlsafe(32)
    with session_factory() as session:
        now = datetime.now(timezone.utc)
        session.add(AnonymousInvitation(
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            expires_at=now + timedelta(hours=24), created_at=now,
        ))
        session.commit()
    response = client.post("/auth/anonymous/challenge", json={
        "invitation": token, "rsa_jwk": rsa_jwk, "signing_jwk": signing_jwk,
    })
    assert response.status_code == 200
    return response.json()


def test_anonymous_login_returns_registered_key_ids_and_does_not_store_ip(
    client, session_factory,
):
    from app.files.schemas import _decode_canonical_base64url

    rsa_jwk, signing_jwk, signing_private = _anonymous_key_material()
    challenge = _anonymous_challenge(client, session_factory, rsa_jwk, signing_jwk)
    canonical = _decode_canonical_base64url(challenge["challenge"])
    r, s = utils.decode_dss_signature(signing_private.sign(canonical, ec.ECDSA(hashes.SHA256())))
    proof = encode64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    response = client.post("/auth/anonymous/login", json={
        "challenge_id": challenge["challenge_id"], "proof": proof,
    })
    assert response.status_code == 200
    key_ids = response.json()["key_ids"]
    assert key_ids["rsa_key_id"] and key_ids["signing_key_id"]
    with session_factory() as session:
        keys = session.scalars(select(RegisteredKey).where(
            RegisteredKey.owner_id == uuid.UUID(response.json()["id"]),
        )).all()
        assert {str(key.id) for key in keys} == set(key_ids.values())
        event = session.scalar(select(AuditLog).where(AuditLog.action == "auth.anonymous.login"))
        assert event is not None and event.ip_address is None


def test_anonymous_login_challenge_is_consumed_after_five_bad_proofs(
    client, session_factory,
):
    rsa_jwk, signing_jwk, _ = _anonymous_key_material()
    challenge = _anonymous_challenge(client, session_factory, rsa_jwk, signing_jwk)
    for _ in range(5):
        response = client.post("/auth/anonymous/login", json={
            "challenge_id": challenge["challenge_id"], "proof": "A" * 86,
        })
        assert response.status_code == 401
    with session_factory() as session:
        row = session.get(AnonymousLoginChallenge, uuid.UUID(challenge["challenge_id"]))
        assert row.attempt_count == 5 and row.consumed_at is not None


def test_me_without_header(client):
    response = client.get("/auth/me")
    assert response.status_code == 401 and response.json() == {"detail": "Not authenticated"}


@pytest.mark.parametrize(
    "make_token",
    [
        lambda: "invalido",
        lambda: forge({"exp": datetime.now(timezone.utc) - timedelta(minutes=1)}),
        lambda: forge(key="x" * 40),
        lambda: forge(drop=("sub",)),
        lambda: forge({"iss": "outro"}),
        lambda: forge(),
        lambda: jwt.encode(
            {
                "sub": str(uuid.uuid4()),
                "iss": JWT_ISSUER,
                "iat": datetime.now(timezone.utc),
                "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            },
            None,
            algorithm="none",
        ),
    ],
)
def test_me_rejects_bad_tokens(client, make_token):
    response = client.get("/auth/me", headers=bearer(make_token()))
    assert response.status_code == 401 and response.json() == GENERIC_401
    assert response.headers["www-authenticate"] == "Bearer"


def test_me_inactive_user_after_token_issued(client, session_factory):
    name = make_user(client)
    token = login(client, name).json()["access_token"]
    assert client.get("/auth/me", headers=bearer(token)).status_code == 200
    set_inactive(session_factory, name)
    response = client.get("/auth/me", headers=bearer(token))
    assert response.status_code == 401 and response.json() == GENERIC_401


def test_me_role_comes_from_db_not_token(client, session_factory):
    name = make_user(client)
    with session_factory() as session:
        user_id = session.scalar(select(User.id).where(func.lower(User.pseudonym) == name))
    token = create_access_token(user_id, "ADMIN")
    response = client.get("/auth/me", headers=bearer(token))
    assert response.status_code == 200 and response.json()["role"] == "USER"


def test_me_database_failure_returns_503(client, monkeypatch):
    def fail_get(*args, **kwargs):
        raise SQLAlchemyError("simulated database failure")

    monkeypatch.setattr(Session, "get", fail_get)
    response = client.get("/auth/me", headers=bearer(forge()))
    assert response.status_code == 503
    assert response.json() == {"detail": "Serviço de autenticação temporariamente indisponível."}


def test_login_same_response_unknown_vs_wrong_password(client):
    name = make_user(client)
    wrong_password = login(client, name, "password-errada-123456")
    unknown_user = login(client, uname("fantasma"))
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json() == GENERIC_401
    assert wrong_password.headers["www-authenticate"] == unknown_user.headers["www-authenticate"] == "Bearer"


def test_login_inactive_user_is_generic_401(client, session_factory):
    name = make_user(client)
    set_inactive(session_factory, name)
    response = login(client, name)
    assert response.status_code == 401 and response.json() == GENERIC_401


def test_login_username_over_128_chars_is_generic_401(client):
    response = login(client, "a" * 129)
    assert response.status_code == 401 and response.json() == GENERIC_401


def test_login_grant_type(client):
    name = make_user(client)
    assert login(client, name, grant_type="outro").status_code == 422
    assert login(client, name, grant_type="password").status_code == 200


def test_login_is_case_insensitive(client):
    name = make_user(client)
    assert login(client, name.upper()).status_code == 200


def test_login_rehashes_legacy_password_hash(client, session_factory):
    name = make_user(client)
    legacy_hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
    legacy_hash = legacy_hasher.hash(PW)
    with session_factory() as session:
        user = session.scalar(select(User).where(User.pseudonym == name))
        user.password_hash = legacy_hash
        session.commit()

    response = login(client, name)
    assert response.status_code == 200
    with session_factory() as session:
        updated_hash = session.scalar(select(User.password_hash).where(User.pseudonym == name))
    assert updated_hash != legacy_hash
    assert updated_hash.startswith("$argon2id$")
    assert PasswordHasher().check_needs_rehash(updated_hash) is False


def test_login_audit_failure_returns_503_without_token(client, monkeypatch):
    def fail_audit(*args, **kwargs):
        raise SQLAlchemyError("simulated audit failure")

    name = make_user(client)
    monkeypatch.setattr("app.auth.router.record_audit_event", fail_audit)
    response = login(client, name)
    assert response.status_code == 503
    assert "access_token" not in response.json()


def test_login_rate_limit_counts_all_capitalizations(client):
    name = make_user(client)
    variants = [name, name.upper(), name.capitalize(), name.swapcase(), name]
    for variant in variants:
        assert login(client, variant, "errada-errada-123456").status_code == 401
    blocked = login(client, name.upper(), "errada-errada-123456")
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    assert login(client, name).status_code == 429


def test_login_success_clears_identity_counter(client):
    name = make_user(client)
    for _ in range(4):
        assert login(client, name, "errada-errada-123456").status_code == 401
    assert login(client, name).status_code == 200
    for _ in range(4):
        assert login(client, name, "errada-errada-123456").status_code == 401


def test_rate_limit_first_block_is_audited_once(client, session_factory):
    name = make_user(client)
    for _ in range(5):
        login(client, name, "errada-errada-123456")
    before = audit_count(session_factory)
    assert login(client, name).status_code == 429
    after_first = audit_count(session_factory)
    assert login(client, name).status_code == 429
    assert after_first == before + 1
    assert audit_count(session_factory) == after_first


def test_unknown_pseudonym_not_stored_in_audit(client, session_factory):
    ghost = uname("fantasma")
    login(client, ghost)
    with session_factory() as session:
        rows = session.scalars(select(AuditLog)).all()
    assert rows
    for row in rows:
        values = {column.name: getattr(row, column.name) for column in AuditLog.__table__.columns}
        assert ghost not in str(values)


def test_register_response_and_storage(client, session_factory):
    name = uname()
    response = register(client, name)
    assert response.status_code == 201
    assert set(response.json()) == {"id", "pseudonym", "role", "created_at"}
    assert response.json()["role"] == "USER"
    with session_factory() as session:
        password_hash = session.scalar(select(User.password_hash).where(User.pseudonym == name))
    assert password_hash.startswith("$argon2id$") and PW not in password_hash


def test_register_duplicate_other_case_is_409(client):
    name = make_user(client)
    response = register(client, name.upper())
    assert response.status_code == 409
    assert response.json() == {"detail": "Não foi possível registar esse pseudónimo."}


def test_register_rejects_extra_fields(client):
    assert register(client, uname(), role="ADMIN").status_code == 422


def test_register_reserved_pseudonym(client):
    assert register(client, "Admin").status_code == 422


def test_register_password_equal_to_pseudonym(client):
    name = "abcdefghijklmnop"
    assert register(client, name, password=name).status_code == 422


def test_register_422_does_not_echo_password(client):
    secret = "curta-SECRETA"
    response = register(client, uname(), password=secret)
    assert response.status_code == 422 and secret not in response.text


def test_register_rate_limit(client):
    for _ in range(5):
        assert register(client, uname()).status_code == 201
    response = register(client, uname())
    assert response.status_code == 429 and int(response.headers["retry-after"]) > 0


def test_concurrent_registration_same_pseudonym(client, prototype_application):
    app = prototype_application
    name = uname("race")
    barrier = threading.Barrier(2)

    def attempt_registration():
        with TestClient(app, client=CLIENT_ADDR) as test_client:
            barrier.wait()
            return register(test_client, name).status_code

    with ThreadPoolExecutor(2) as executor:
        futures = [executor.submit(attempt_registration) for _ in range(2)]
        codes = sorted(future.result() for future in futures)
    assert codes == [201, 409]


def test_unique_index_on_lower_pseudonym_exists(engine):
    names = {index["name"] for index in inspect(engine).get_indexes("users")}
    assert "uq_users_pseudonym_lower" in names


def test_register_fails_closed_when_audit_fails(client, session_factory, monkeypatch):
    def fail_audit(*args, **kwargs):
        raise SQLAlchemyError("simulated failure")

    monkeypatch.setattr("app.auth.router.record_audit_event", fail_audit)
    name = uname()
    response = register(client, name)
    assert response.status_code == 503
    with session_factory() as session:
        assert session.scalar(select(User).where(User.pseudonym == name)) is None
