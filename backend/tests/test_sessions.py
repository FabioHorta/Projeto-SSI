"""Integration tests for cookie sessions, CSRF and logout (separate *_test DB)."""

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import Response
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.auth import sessions
from app.config import settings
from app.db import get_db
from app.main import app
from app.models import AuthSession, AuthType, Base, User

CLIENT_ADDR = ("203.0.113.10", 50000)
COOKIE = settings.session_cookie_name
ORIGIN = settings.public_origin
NOT_AUTH = {"detail": "Not authenticated."}
CSRF_FAIL = {"detail": "CSRF validation failed."}


# ---------- fixtures ----------

def _test_url():
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        return make_url(url)
    return make_url(settings.database_url).set(database=f"{settings.postgres_db}_test")


@pytest.fixture(scope="session")
def engine():
    url = _test_url()
    assert url.database.endswith("_test"), "refusing to run outside a *_test database"
    eng = create_engine(url)
    try:
        eng.connect().close()
    except OperationalError:
        pytest.fail(f"Test database unreachable ({url.database}).", pytrace=False)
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


@pytest.fixture
def client(session_factory):
    def override():
        s = session_factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override
    # https base URL: the session cookie is Secure
    with TestClient(app, base_url="https://testserver", client=CLIENT_ADDR) as c:
        yield c
    app.dependency_overrides.clear()


# ---------- helpers ----------

def make_user(session_factory):
    name = f"s_{uuid.uuid4().hex[:12]}"
    with session_factory() as db:
        db.add(User(auth_type=AuthType.PSEUDONYM, pseudonym=name))
        db.commit()
    return name


def open_session(session_factory, name, **kwargs):
    """Returns (raw_token, csrf_token, session_id)."""
    with session_factory() as db:
        user = db.scalar(select(User).where(func.lower(User.pseudonym) == name.lower()))
        raw, row = sessions.create_session(db, user, auth_method="oidc", **kwargs)
        return raw, row.csrf_token, row.id


def cookie(raw):
    return {"Cookie": f"{COOKIE}={raw}"}


def unsafe(raw, csrf, origin=ORIGIN):
    headers = {**cookie(raw), "X-CSRF-Token": csrf}
    if origin is not None:
        headers["Origin"] = origin
    return headers


def patch_row(session_factory, sid, **values):
    with session_factory() as db:
        row = db.get(AuthSession, sid)
        for key, value in values.items():
            setattr(row, key, value)
        db.commit()


def read_row(session_factory, sid):
    with session_factory() as db:
        row = db.get(AuthSession, sid)
        db.expunge(row)
        return row


def now():
    return datetime.now(timezone.utc)


@pytest.fixture
def live(session_factory):
    name = make_user(session_factory)
    raw, csrf, sid = open_session(session_factory, name)
    return {"name": name, "raw": raw, "csrf": csrf, "sid": sid}


# ---------- reading a session ----------

def test_session_requires_cookie(client):
    r = client.get("/auth/session")
    assert r.status_code == 401 and r.json() == NOT_AUTH


@pytest.mark.parametrize("value", ["garbage", "a" * 129, "x" * 43])
def test_session_rejects_bad_cookie(client, value):
    r = client.get("/auth/session", headers=cookie(value))
    assert r.status_code == 401 and r.json() == NOT_AUTH


def test_session_returns_user_and_csrf_token(client, live):
    r = client.get("/auth/session", headers=cookie(live["raw"]))
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"id", "pseudonym", "name", "role", "csrf_token"}
    assert body["csrf_token"] == live["csrf"] and body["role"] == "USER"
    assert r.headers["cache-control"] == "no-store"
    assert "password" not in r.text and live["raw"] not in r.text


def test_token_is_stored_hashed(session_factory, live):
    row = read_row(session_factory, live["sid"])
    assert row.id == sessions.hash_token(live["raw"]) and row.id != live["raw"]
    assert len(row.id) == 64


def test_absolute_lifetime_is_set_from_settings(session_factory, live):
    row = read_row(session_factory, live["sid"])
    assert row.expires_at - row.created_at == timedelta(
        seconds=settings.session_absolute_timeout_seconds
    )


# ---------- expiry, revocation, inactive users ----------

def test_idle_timeout(client, session_factory, live):
    idle = settings.session_idle_timeout_seconds
    patch_row(session_factory, live["sid"], last_seen_at=now() - timedelta(seconds=idle + 5))
    r = client.get("/auth/session", headers=cookie(live["raw"]))
    assert r.status_code == 401 and r.json() == NOT_AUTH


def test_absolute_timeout(client, session_factory, live):
    patch_row(session_factory, live["sid"], expires_at=now() - timedelta(seconds=1))
    r = client.get("/auth/session", headers=cookie(live["raw"]))
    assert r.status_code == 401 and r.json() == NOT_AUTH


def test_revoked_session_is_rejected(client, session_factory, live):
    patch_row(session_factory, live["sid"], revoked_at=now())
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 401


def test_inactive_user_is_rejected(client, session_factory, live):
    with session_factory() as db:
        user = db.scalar(select(User).where(func.lower(User.pseudonym) == live["name"]))
        user.is_active = False
        db.commit()
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 401


def test_activity_refreshes_last_seen_after_interval(client, session_factory, live):
    old = now() - timedelta(minutes=5)
    patch_row(session_factory, live["sid"], last_seen_at=old)
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 200
    assert read_row(session_factory, live["sid"]).last_seen_at > old + timedelta(minutes=4)


def test_recent_activity_does_not_write(client, session_factory, live):
    recent = now() - timedelta(seconds=5)
    patch_row(session_factory, live["sid"], last_seen_at=recent)
    before = read_row(session_factory, live["sid"]).last_seen_at
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 200
    assert read_row(session_factory, live["sid"]).last_seen_at == before


# ---------- rotation and bulk revocation ----------

def test_rotation_revokes_previous_session(client, session_factory, live):
    raw2, _, _ = open_session(session_factory, live["name"], previous_token=live["raw"])
    assert raw2 != live["raw"]
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 401
    assert client.get("/auth/session", headers=cookie(raw2)).status_code == 200


def test_create_session_rejects_unknown_method(session_factory, live):
    with session_factory() as db:
        user = db.scalar(select(User).where(func.lower(User.pseudonym) == live["name"]))
        with pytest.raises(ValueError):
            sessions.create_session(db, user, auth_method="password")


# ---------- CSRF and logout ----------

def test_logout_without_session_is_401_before_csrf(client):
    r = client.post("/auth/logout", headers={"Origin": ORIGIN})
    assert r.status_code == 401 and r.json() == NOT_AUTH


def test_logout_requires_csrf_header(client, live):
    r = client.post("/auth/logout", headers={**cookie(live["raw"]), "Origin": ORIGIN})
    assert r.status_code == 403 and r.json() == CSRF_FAIL
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 200


def test_logout_rejects_wrong_csrf_token(client, live):
    r = client.post("/auth/logout", headers=unsafe(live["raw"], "x" * 43))
    assert r.status_code == 403 and r.json() == CSRF_FAIL


def test_logout_rejects_missing_origin(client, live):
    r = client.post("/auth/logout", headers=unsafe(live["raw"], live["csrf"], origin=None))
    assert r.status_code == 403 and r.json() == CSRF_FAIL


@pytest.mark.parametrize("origin", ["http://evil.example", "https://localhost:8000", "null"])
def test_logout_rejects_wrong_origin(client, live, origin):
    r = client.post("/auth/logout", headers=unsafe(live["raw"], live["csrf"], origin=origin))
    assert r.status_code == 403 and r.json() == CSRF_FAIL


def test_logout_invalidates_session_server_side(client, session_factory, live):
    r = client.post("/auth/logout", headers=unsafe(live["raw"], live["csrf"]))
    assert r.status_code == 204 and r.content == b""
    set_cookie = r.headers["set-cookie"].lower()
    assert COOKIE.lower() in set_cookie and "max-age=0" in set_cookie
    assert read_row(session_factory, live["sid"]).revoked_at is not None
    # replay of the old cookie must fail
    assert client.get("/auth/session", headers=cookie(live["raw"])).status_code == 401
    again = client.post("/auth/logout", headers=unsafe(live["raw"], live["csrf"]))
    assert again.status_code == 401


def test_csrf_token_is_per_session(session_factory, live):
    _, csrf2, _ = open_session(session_factory, live["name"])
    assert csrf2 != live["csrf"]


# ---------- cookie attributes ----------

def test_cookie_attributes():
    r = Response()
    sessions.set_session_cookie(r, "tok")
    header = r.headers["set-cookie"].lower()
    assert header.startswith("__host-session=tok")
    for attr in ("secure", "httponly", "samesite=lax", "path=/"):
        assert attr in header
    assert "domain" not in header


# ---------- fail closed ----------

def test_database_failure_gives_503(client, live, monkeypatch):
    def boom(*a, **k):
        raise SQLAlchemyError("simulated failure")

    monkeypatch.setattr("app.auth.sessions.load_session", boom)
    r = client.get("/auth/session", headers=cookie(live["raw"]))
    assert r.status_code == 503
    assert r.json() == {"detail": "Authentication service temporarily unavailable."}
    assert "simulated" not in r.text


def test_purge_removes_only_sessions_stale_beyond_grace(session_factory, live):
    long_ago = now() - timedelta(days=2)
    recent = now() - timedelta(hours=1)
    ids = {}
    for label in ("expired", "revoked", "idle", "recent_revoked", "recent_expired"):
        _, _, sid = open_session(session_factory, live["name"])
        ids[label] = sid
    patch_row(session_factory, ids["expired"], expires_at=long_ago)
    patch_row(session_factory, ids["revoked"], revoked_at=long_ago)
    patch_row(session_factory, ids["idle"], last_seen_at=long_ago)
    patch_row(session_factory, ids["recent_revoked"], revoked_at=recent)
    patch_row(session_factory, ids["recent_expired"], expires_at=recent)
    with session_factory() as db:
        assert sessions.purge_stale_sessions(db) == 3
    with session_factory() as db:
        remaining = set(db.scalars(select(AuthSession.id)))
    assert remaining == {live["sid"], ids["recent_revoked"], ids["recent_expired"]}


def test_logout_database_failure_gives_503(client, session_factory, live, monkeypatch):
    def boom(*a, **k):
        raise SQLAlchemyError("simulated failure")

    monkeypatch.setattr("app.auth.sessions.revoke", boom)
    r = client.post("/auth/logout", headers=unsafe(live["raw"], live["csrf"]))
    assert r.status_code == 503
    assert r.json() == {"detail": "Authentication service temporarily unavailable."}
    assert "simulated" not in r.text
    assert "set-cookie" not in r.headers
    assert read_row(session_factory, live["sid"]).revoked_at is None


def test_key_registration_rotates_session_and_csrf_atomically(client, session_factory, live):
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
    from app.auth.key_registry import encode64
    private = ec.generate_private_key(ec.SECP256R1())
    e = private.public_key().public_numbers()
    r = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key().public_numbers()
    headers = unsafe(live['raw'], live['csrf'])
    challenge = client.post('/auth/keys/challenge', headers=headers, json={
        'rsa_jwk': {'kty': 'RSA', 'n': encode64(r.n.to_bytes(384, 'big')), 'e': 'AQAB'},
        'signing_jwk': {'kty': 'EC', 'crv': 'P-256', 'x': encode64(e.x.to_bytes(32, 'big')), 'y': encode64(e.y.to_bytes(32, 'big'))}})
    assert challenge.status_code == 200
    body = challenge.json()
    association = base64.urlsafe_b64decode(body['association'] + '==')
    a, b = utils.decode_dss_signature(private.sign(association, ec.ECDSA(hashes.SHA256())))
    response = client.post('/auth/keys', headers=headers, json={
        'challenge_id': body['challenge_id'], 'proof': encode64(a.to_bytes(32, 'big') + b.to_bytes(32, 'big'))})
    assert response.status_code == 200
    fresh = client.cookies.get(COOKIE)
    assert fresh and fresh != live['raw']
    assert read_row(session_factory, live['sid']).revoked_at is not None
    assert client.get('/auth/session', headers=cookie(live['raw'])).status_code == 401
    active = client.get('/auth/session', headers=cookie(fresh))
    assert active.status_code == 200
    assert active.json()['csrf_token'] == response.json()['csrf_token'] != live['csrf']
    assert client.post('/auth/logout', headers=unsafe(fresh, live['csrf'])).status_code == 403
