import httpx
import pytest
from app.auth.oidc_client import validate_id_token, OidcError, checked_endpoint
import time
from joserfc import jwt
from joserfc.jwk import RSAKey
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode, urlsplit
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.exc import SQLAlchemyError
from app.auth import oidc_router
from app.auth.oidc_client import OidcProvider
from app.auth.oidc_models import OidcState
from app.auth.sessions import hash_token
from app.db import get_db
from app.models import User, AuthSession, AuthType


def test_endpoint_rejects_cross_origin():
    with pytest.raises(OidcError):
        checked_endpoint("https://idp.example", "https://evil.example/token")


@pytest.mark.parametrize(
    "url", ["http://idp.example/token", "https://idp.example/token#x", "https://u:p@idp.example/token"]
)
def test_endpoint_rejects_unsafe_url(url):
    with pytest.raises(OidcError):
        checked_endpoint("https://idp.example", url)


def test_endpoint_allows_same_origin():
    assert checked_endpoint("https://idp.example/tenant", "https://idp.example/token") == "https://idp.example/token"


@pytest.fixture(scope="module")
def signing_key():
    return RSAKey.generate_key(2048, parameters={"kid": "synthetic"})


def claims(**changes):
    result = {
        "iss": "https://idp.example",
        "sub": "institutional-subject",
        "aud": "client",
        "nonce": "nonce",
        "iat": int(time.time()),
        "exp": int(time.time()) + 120,
    }
    result.update(changes)
    return result


def signed(key, payload):
    return jwt.encode({"alg": "RS256", "kid": "synthetic"}, payload, key)


def verify(key, payload):
    return validate_id_token(
        signed(key, payload), {"keys": [key.as_dict()]}, issuer="https://idp.example", client_id="client", nonce="nonce"
    )


def test_valid_signed_identity(signing_key):
    assert verify(signing_key, claims())["sub"] == "institutional-subject"


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "https://evil.example"},
        {"aud": "different-client"},
        {"nonce": "wrong"},
        {"exp": 1},
        {"iat": int(time.time()) + 10000},
        {"sub": ""},
        {"sub": 123},
        {"azp": "other-client"},
        {"aud": ["client", "other"]},
        {"aud": ["client", "other"], "azp": "other"},
        {"nonce": None},
        {"exp": None},
    ],
)
def test_bad_signed_claims_rejected(signing_key, changes):
    with pytest.raises(OidcError):
        verify(signing_key, claims(**changes))


def test_multiple_audiences_require_matching_azp(signing_key):
    assert verify(signing_key, claims(aud=["client", "other"], azp="client"))


def test_wrong_signing_key_rejected(signing_key):
    other = RSAKey.generate_key(2048, parameters={"kid": "synthetic"})
    with pytest.raises(OidcError):
        validate_id_token(
            signed(other, claims()),
            {"keys": [signing_key.as_dict()]},
            issuer="https://idp.example",
            client_id="client",
            nonce="nonce",
        )


def test_hmac_algorithm_confusion_rejected(signing_key):
    from joserfc.jwk import OctKey

    token = jwt.encode({"alg": "HS256"}, claims(), OctKey.generate_key(256))
    with pytest.raises(OidcError):
        validate_id_token(
            token, {"keys": [signing_key.as_dict()]}, issuer="https://idp.example", client_id="client", nonce="nonce"
        )


class FakeProvider:
    issuer = "https://idp.example"
    calls = 0
    fail = False

    def authorization_url(self, **params):
        self.params = params
        return self.issuer + "/authorize?" + urlencode(params)

    def identity(self, *, code, nonce, verifier):
        self.calls += 1
        assert nonce == self.params["nonce"] and verifier == self.params["verifier"]
        if self.fail:
            raise OidcError("synthetic provider failure")
        return {"sub": "institutional-subject", "email": "existing@example.test"}


@pytest.fixture
def flow(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    for table in (User.__table__, AuthSession.__table__, OidcState.__table__):
        table.create(engine)
    factory = sessionmaker(engine)
    app = FastAPI()
    app.include_router(oidc_router.router)

    def db():
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = db
    from app.auth.rate_limit import RegistrationRateLimiter

    limiter = RegistrationRateLimiter(max_attempts=10, window_seconds=300)
    app.dependency_overrides[oidc_router.get_oidc_limiter] = lambda: limiter
    provider = FakeProvider()
    app.dependency_overrides[oidc_router.get_oidc_provider] = lambda: provider
    events = []

    def audit(db, **values):
        assert values["commit"] is False
        events.append(values)

    monkeypatch.setattr(oidc_router, "record_audit_event", audit)
    with TestClient(app, base_url="https://testserver") as client:
        yield client, factory, provider, events, app
    engine.dispose()


def start(client):
    response = client.get("/auth/oidc/login", follow_redirects=False)
    assert response.status_code == 302
    return parse_qs(urlsplit(response.headers["location"]).query)["state"][0]


def finish(client, state):
    return client.get("/auth/callback", params={"state": state, "code": "synthetic-code"}, follow_redirects=False)


def test_start_state_browser_cookie_and_success(flow):
    client, factory, provider, events, _ = flow
    state = start(client)
    with factory() as db:
        attempt = db.get(OidcState, hash_token(state))
        assert attempt and attempt.state_hash != state
        assert attempt.browser_hash == hash_token(client.cookies.get(oidc_router.BINDING_COOKIE))
        assert (attempt.expires_at - attempt.created_at).total_seconds() == 300
        assert len(attempt.verifier) >= 43
    result = finish(client, state)
    assert result.status_code == 303
    assert "__Host-session=" in result.headers["set-cookie"]
    assert "HttpOnly" in result.headers["set-cookie"] and "Secure" in result.headers["set-cookie"]
    assert len(events) == 1 and events[0]["outcome"].value == "SUCCESS"
    with factory() as db:
        user = db.scalar(select(User))
        assert user.sso_subject == "institutional-subject" and user.email is None
        assert db.scalar(select(AuthSession)).auth_method == "oidc"


def test_replay_rejected_without_second_exchange(flow):
    client, factory, provider, _, _ = flow
    state = start(client)
    binding = client.cookies.get(oidc_router.BINDING_COOKIE)
    assert finish(client, state).status_code == 303
    client.cookies.set(oidc_router.BINDING_COOKIE, binding)
    assert finish(client, state).status_code == 400
    assert provider.calls == 1


def test_at24_oidc_login_rotates_cookie_and_revokes_previous_server_session(flow):
    client, factory, _, _, _ = flow
    assert finish(client, start(client)).status_code == 303
    first = client.cookies.get('__Host-session')
    assert first
    assert finish(client, start(client)).status_code == 303
    second = client.cookies.get('__Host-session')
    assert second and second != first
    with factory() as db:
        assert db.get(AuthSession, hash_token(first)).revoked_at is not None
        assert db.get(AuthSession, hash_token(second)).revoked_at is None


def test_at24_attacker_supplied_prelogin_cookie_is_never_promoted(flow):
    client, factory, _, _, _ = flow
    planted = 'attacker-chosen-preauthentication-token'
    client.cookies.set('__Host-session', planted, domain='testserver.local', path='/')
    response = finish(client, start(client))
    assert response.status_code == 303
    assert planted not in response.headers['set-cookie']
    with factory() as db:
        assert db.get(AuthSession, hash_token(planted)) is None
        assert db.scalar(select(func.count()).select_from(AuthSession)) == 1


def test_wrong_browser_and_unknown_state_rejected(flow):
    client, _, provider, _, _ = flow
    state = start(client)
    original = client.cookies.get(oidc_router.BINDING_COOKIE)
    client.cookies.clear()
    client.cookies.set(oidc_router.BINDING_COOKIE, "different-browser-cookie-123456")
    assert finish(client, state).status_code == 400
    client.cookies.clear()
    client.cookies.set(oidc_router.BINDING_COOKIE, original)
    assert finish(client, "unknown-state-value-long-enough").status_code == 400
    assert provider.calls == 0
    assert finish(client, state).status_code == 303


def test_expired_state_rejected(flow):
    client, factory, provider, _, _ = flow
    state = start(client)
    with factory() as db:
        db.get(OidcState, hash_token(state)).expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    assert finish(client, state).status_code == 400
    assert provider.calls == 0


def test_provider_failure_still_consumes_state(flow):
    client, factory, provider, _, _ = flow
    state = start(client)
    provider.fail = True
    assert finish(client, state).status_code == 400
    provider.fail = False
    assert finish(client, state).status_code == 400
    assert provider.calls == 1
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(AuthSession)) == 0


def test_email_never_links_pseudonym(flow):
    client, factory, _, _, _ = flow
    with factory() as db:
        db.add(User(auth_type=AuthType.PSEUDONYM, pseudonym="existing", email="existing@example.test"))
        db.commit()
    assert finish(client, start(client)).status_code == 303
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 2


def test_audit_failure_rolls_back_session_and_user(flow, monkeypatch):
    client, factory, _, _, _ = flow

    def fail(*args, **kwargs):
        raise SQLAlchemyError("synthetic audit outage")

    monkeypatch.setattr(oidc_router, "record_audit_event", fail)
    assert finish(client, start(client)).status_code == 503
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 0
        assert db.scalar(select(func.count()).select_from(AuthSession)) == 0


def test_unconfigured_provider_safe_503(flow):
    client, _, _, _, app = flow
    app.dependency_overrides.pop(oidc_router.get_oidc_provider)
    assert client.get("/auth/oidc/login").status_code == 503
    assert client.get("/auth/callback").status_code == 503


def test_real_authorization_url_uses_pkce_s256(monkeypatch):
    provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback")
    monkeypatch.setattr(provider, "metadata", lambda: {"authorization_endpoint": "https://idp.example/authorize"})
    url = provider.authorization_url(state="state", nonce="nonce", verifier="a" * 64)
    params = parse_qs(urlsplit(url).query)
    import hashlib
    import base64

    assert params["code_challenge_method"] == ["S256"]
    assert params["code_challenge"] == [
        base64.urlsafe_b64encode(hashlib.sha256(b"a" * 64).digest()).rstrip(b"=").decode()
    ]
    assert "code_verifier" not in params


def test_access_token_hash_is_validated(signing_key):
    import hashlib
    import base64

    access = "synthetic-access-token"
    correct = base64.urlsafe_b64encode(hashlib.sha256(access.encode()).digest()[:16]).rstrip(b"=").decode()
    token = signed(signing_key, claims(at_hash=correct))
    args = dict(issuer="https://idp.example", client_id="client", nonce="nonce")
    assert validate_id_token(token, {"keys": [signing_key.as_dict()]}, access_token=access, **args)
    with pytest.raises(OidcError):
        validate_id_token(token, {"keys": [signing_key.as_dict()]}, access_token="different", **args)
    with pytest.raises(OidcError):
        validate_id_token(token, {"keys": [signing_key.as_dict()]}, **args)


@pytest.mark.parametrize(
    "changes",
    [{"exp": float("nan")}, {"exp": float("inf")}, {"iat": True}, {"amr": "password"}, {"auth_time": "yesterday"}],
)
def test_invalid_optional_oidc_claims_rejected(signing_key, changes):
    with pytest.raises(OidcError):
        verify(signing_key, claims(**changes))


@pytest.mark.parametrize(
    "endpoint", ["http://localhost:8080/token", "http://127.0.0.1:8080/token", "http://[::1]:8080/token"]
)
def test_insecure_loopback_requires_explicit_opt_in(endpoint):
    with pytest.raises(OidcError):
        checked_endpoint(endpoint, endpoint)
    assert checked_endpoint(endpoint, endpoint, True) == endpoint


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": "https://evil.example"},
        {"token_endpoint": "https://evil.example/token"},
        {"jwks_uri": "http://idp.example/jwks"},
        {"authorization_endpoint": "https://evil.example/authorize"},
        {"id_token_signing_alg_values_supported": ["HS256"]},
    ],
)
def test_discovery_rejects_unsafe_metadata(monkeypatch, changes):
    provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback")
    metadata = {
        "issuer": provider.issuer,
        "authorization_endpoint": provider.issuer + "/authorize",
        "token_endpoint": provider.issuer + "/token",
        "jwks_uri": provider.issuer + "/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    metadata.update(changes)
    monkeypatch.setattr(provider, "_json", lambda *args: metadata)
    with pytest.raises(OidcError):
        provider.metadata()


@pytest.mark.parametrize("status,body", [(302, b"{}"), (200, b"a" * 131073), (200, b"[]"), (200, b"broken json")])
def test_transport_rejects_redirect_large_or_invalid_response(monkeypatch, status, body):
    import httpx

    real_client = httpx.Client
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, content=body, headers={"location": "https://evil.example"})

    def factory(**kwargs):
        assert kwargs["follow_redirects"] is False and kwargs["trust_env"] is False
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "Client", factory)
    provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback")
    with pytest.raises(OidcError):
        provider._json("GET", "https://idp.example/metadata")
    assert len(requests) == 1


def test_repeat_identity_reuses_account(flow):
    client, factory, _, events, _ = flow
    assert finish(client, start(client)).status_code == 303
    assert finish(client, start(client)).status_code == 303
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 1
        rows = db.scalars(select(AuthSession)).all()
        assert len(rows) == 2 and sum(row.revoked_at is not None for row in rows) == 1
    assert len(events) == 2


def test_display_name_held_by_other_identity_does_not_block_login(flow, monkeypatch):
    client, factory, provider, _, _ = flow
    with factory() as db:
        db.add(User(auth_type=AuthType.SSO, sso_issuer="https://old-idp.example",
                    sso_subject="other-subject", username="Alice"))
        db.commit()
    original = provider.identity
    monkeypatch.setattr(provider, "identity",
                        lambda **values: original(**values) | {"preferred_username": "alice"})
    assert finish(client, start(client)).status_code == 303
    with factory() as db:
        new = db.scalar(select(User).where(User.sso_subject == "institutional-subject"))
        assert new.username is None
        assert db.scalar(select(User.username).where(User.sso_subject == "other-subject")) == "Alice"


def test_inactive_identity_denied(flow):
    client, factory, _, events, _ = flow
    with factory() as db:
        db.add(
            User(
                auth_type=AuthType.SSO,
                sso_issuer="https://idp.example",
                sso_subject="institutional-subject",
                is_active=False,
            )
        )
        db.commit()
    assert finish(client, start(client)).status_code == 403
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(AuthSession)) == 0
    assert not events


def test_duplicate_callback_parameters_rejected(flow):
    client, _, provider, _, _ = flow
    state = start(client)
    response = client.get("/auth/callback", params=[("state", state), ("state", state), ("code", "code")])
    assert response.status_code == 400 and provider.calls == 0


@pytest.mark.parametrize("field", ["id_token_signing_alg_values_supported", "token_endpoint_auth_methods_supported"])
@pytest.mark.parametrize("value", [None, 7, "RS256", [None]])
def test_malformed_metadata_capabilities_fail_closed(monkeypatch, field, value):
    provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback")
    meta = {
        "issuer": provider.issuer,
        "authorization_endpoint": provider.issuer + "/authorize",
        "token_endpoint": provider.issuer + "/token",
        "jwks_uri": provider.issuer + "/jwks",
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }
    meta[field] = value
    monkeypatch.setattr(provider, "_json", lambda *args: meta)
    with pytest.raises(OidcError):
        provider.metadata()


def test_start_limit_precedes_provider_and_state_creation(flow):
    client, factory, provider, _, app = flow
    from app.auth.rate_limit import RegistrationRateLimiter

    app.dependency_overrides[oidc_router.get_oidc_limiter] = lambda: limiter
    limiter = RegistrationRateLimiter(max_attempts=10, window_seconds=300)
    provider.starts = 0
    original = provider.authorization_url

    def counted(**kwargs):
        provider.starts += 1
        return original(**kwargs)

    provider.authorization_url = counted
    for _ in range(10):
        start(client)
    blocked = client.get("/auth/oidc/login", follow_redirects=False)
    assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
    assert provider.starts == 10
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(OidcState)) == 10


def test_state_capacity_precedes_provider_request(flow):
    client, factory, provider, _, _ = flow
    now = datetime.now(timezone.utc)
    with factory() as db:
        db.add_all(
            [
                OidcState(
                    state_hash=hash_token(str(i)),
                    browser_hash="a" * 64,
                    nonce="nonce",
                    verifier="verifier",
                    issuer=provider.issuer,
                    created_at=now,
                    expires_at=now + timedelta(seconds=300),
                )
                for i in range(1000)
            ]
        )
        db.commit()

    def must_not_call(**kwargs):
        raise AssertionError("provider contacted despite capacity limit")

    provider.authorization_url = must_not_call
    assert client.get("/auth/oidc/login", follow_redirects=False).status_code == 503
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(OidcState)) == 1000


def test_expired_attempts_purged_before_capacity_check(flow):
    client, factory, provider, _, _ = flow
    now = datetime.now(timezone.utc)
    with factory() as db:
        db.add_all(
            [
                OidcState(
                    state_hash=hash_token(str(i)),
                    browser_hash="a" * 64,
                    nonce="nonce",
                    verifier="verifier",
                    issuer=provider.issuer,
                    created_at=now - timedelta(seconds=400),
                    expires_at=now - timedelta(seconds=1),
                )
                for i in range(1000)
            ]
        )
        db.commit()
    start(client)
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(OidcState)) == 1


@pytest.mark.parametrize("endpoint", [None, 123, {}, []])
def test_malformed_endpoint_types_fail_closed(endpoint):
    with pytest.raises(OidcError):
        checked_endpoint("https://idp.example", endpoint)


def test_start_reserves_state_before_provider_network(flow):
    client, factory, provider, _, _ = flow
    original = provider.authorization_url

    def inspect_reservation(**kwargs):
        with factory() as db:
            assert db.get(OidcState, hash_token(kwargs["state"])) is not None
        return original(**kwargs)

    provider.authorization_url = inspect_reservation
    start(client)


def test_transport_rejects_compression_before_reading_body(monkeypatch):
    import httpx

    class Unreadable(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("compressed provider body must not be read")
            yield b""

    real_client = httpx.Client

    def handler(request):
        assert request.headers["accept-encoding"] == "identity"
        return httpx.Response(200, headers={"content-encoding": "gzip"}, stream=Unreadable())

    monkeypatch.setattr(httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback")
    with pytest.raises(OidcError):
        provider._json("GET", "https://idp.example/metadata")


def test_database_rollback_failure_still_returns_safe_unavailable():
    from unittest.mock import Mock

    db = Mock()
    db.rollback.side_effect = SQLAlchemyError("synthetic internal database diagnostic")
    error = oidc_router._unavailable(db)
    assert error.status_code == 503
    assert "synthetic" not in error.detail


def test_explicit_ca_replaces_public_trust_store_for_provider_requests(monkeypatch):
    seen = []

    class Client:
        def __init__(self, **kwargs):
            seen.append(kwargs["verify"])
            raise httpx.ConnectError("synthetic: no network in tests")

    monkeypatch.setattr("app.auth.oidc_client.httpx.Client", Client)
    for ca_file, expected in ((None, True), ("/run/ca/demo.pem", "/run/ca/demo.pem")):
        provider = OidcProvider("https://idp.example", "client", None, "https://testserver/auth/callback",
                                ca_file=ca_file)
        with pytest.raises(OidcError):
            provider.metadata()
        assert seen[-1] == expected
