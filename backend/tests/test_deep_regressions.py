"""Offline regressions for confirmed validation findings; no real database or service."""
import importlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

from app.auth.rate_limit import LoginRateLimiter, RegistrationRateLimiter
from app.config import Settings
from app.db import get_db
from app.files.schemas import FileRef, OwnerOnlyUploadParts
from app.models import Role
from test_file_policies import FILE_ID, valid_upload
import test_file_router as router_fixtures
import starlette.formparsers as formparsers

auth = importlib.import_module('app.auth.router')
rate_limits = importlib.import_module('app.auth.rate_limit')


def test_login_reserves_only_five_concurrent_attempts():
    limiter, barrier = LoginRateLimiter(), Barrier(12)

    def attempt(_):
        barrier.wait(timeout=10)
        return limiter.reserve('203.0.113.10', 'synthetic-user')

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(12)))
    assert sum(not decision.retry_after for decision, _ in results) == 5
    for _, ticket in results:
        if ticket is not None:
            limiter.finish('203.0.113.10', 'synthetic-user', ticket, succeeded=False)
    assert limiter.check('203.0.113.10', 'SYNTHETIC-USER').retry_after > 0


def test_registration_accounts_for_concurrent_requests_atomically():
    limiter, barrier = RegistrationRateLimiter(), Barrier(12)

    def attempt(_):
        barrier.wait(timeout=10)
        return limiter.reserve('203.0.113.10')

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(attempt, range(12)))
    assert sum(not result.retry_after for result in results) == 5


def test_success_preserves_newer_failure_and_other_pending_reservations():
    limiter = LoginRateLimiter()
    _, first = limiter.reserve('203.0.113.10', 'user')
    _, second = limiter.reserve('203.0.113.10', 'user')
    limiter.finish('203.0.113.10', 'user', second, succeeded=False)
    limiter.finish('203.0.113.10', 'user', first, succeeded=True)
    tickets = [limiter.reserve('203.0.113.10', 'user')[1] for _ in range(4)]
    assert all(ticket is not None for ticket in tickets)
    assert limiter.reserve('203.0.113.10', 'user')[0].retry_after > 0
    limiter.finish('203.0.113.10', 'user', first, succeeded=True)
    assert limiter.reserve('203.0.113.10', 'user')[0].retry_after > 0


def test_success_does_not_exhaust_global_failed_attempt_budget():
    limiter = LoginRateLimiter()
    for i in range(60):
        decision, ticket = limiter.reserve('203.0.113.10', f'user-{i}')
        assert decision.retry_after == 0
        limiter.finish('203.0.113.10', f'user-{i}', ticket, succeeded=True)


def test_success_preserves_another_inflight_request():
    limiter = LoginRateLimiter()
    _, first = limiter.reserve('203.0.113.10', 'user')
    _, pending = limiter.reserve('203.0.113.10', 'user')
    limiter.finish('203.0.113.10', 'user', first, succeeded=True)
    assert pending.pending
    for _ in range(4):
        assert limiter.reserve('203.0.113.10', 'user')[0].retry_after == 0
    assert limiter.reserve('203.0.113.10', 'user')[0].retry_after > 0


def test_success_clears_only_older_identity_failures():
    limiter = LoginRateLimiter()
    for _ in range(4):
        _, ticket = limiter.reserve('203.0.113.10', 'user')
        limiter.finish('203.0.113.10', 'user', ticket, succeeded=False)
    _, success = limiter.reserve('203.0.113.10', 'user')
    limiter.finish('203.0.113.10', 'user', success, succeeded=True)
    for _ in range(5):
        assert limiter.reserve('203.0.113.10', 'user')[0].retry_after == 0
    assert limiter.reserve('203.0.113.10', 'user')[0].retry_after > 0


def test_failed_attempts_still_enforce_ip_budget_and_expire():
    limiter = LoginRateLimiter()
    with patch.object(rate_limits, 'monotonic', return_value=0):
        for i in range(50):
            decision, ticket = limiter.reserve('203.0.113.10', f'user-{i}')
            assert decision.retry_after == 0
            limiter.finish('203.0.113.10', f'user-{i}', ticket, succeeded=False)
        blocked, ticket = limiter.reserve('203.0.113.10', 'another-user')
        assert blocked.scope == 'ip' and blocked.retry_after > 0 and ticket is None
    with patch.object(rate_limits, 'monotonic', return_value=901):
        assert limiter.reserve('203.0.113.10', 'another-user')[0].retry_after == 0


@pytest.mark.parametrize('path', [('manifest', 'format_version'), ('manifest', 'revision'),
                                 ('encrypted_metadata', 'format_version')])
@pytest.mark.parametrize('value', [True, 1.0, '1'])
def test_wire_integer_literals_reject_other_types(path, value):
    parts = valid_upload()
    parts[path[0]][path[1]] = value
    with pytest.raises(ValidationError):
        OwnerOnlyUploadParts.model_validate(parts)


@pytest.mark.parametrize('value', [True, 1.0, '1'])
def test_file_reference_revision_is_an_actual_integer(value):
    with pytest.raises(ValidationError):
        FileRef(file_id=FILE_ID, revision=value, sharing_mode='owner_only')


@pytest.mark.parametrize('username,password', [('synthetic user', 'synthetic pass phrase'),
                                               ('user+@%', 'pass+@%:/?'), ('utilisateur', 'phrase-é')])
def test_database_url_credentials_round_trip(username, password):
    settings = Settings(_env_file=None, postgres_user=username, postgres_password=password)
    parsed = make_url(settings.database_url)
    assert parsed.username == username
    assert parsed.password == password


@pytest.mark.parametrize('touch', [30, 60])
def test_touch_interval_must_be_below_idle_timeout(touch):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, session_idle_timeout_seconds=30, session_touch_interval_seconds=touch)


def test_valid_timing_configuration_remains_accepted():
    assert Settings(_env_file=None, session_idle_timeout_seconds=30,
                    session_touch_interval_seconds=10).session_touch_interval_seconds == 10


@pytest.mark.parametrize('filename', [None, 'manifest.json'])
def test_oversize_manifest_is_413_with_or_without_filename(filename):
    fixture = router_fixtures.FileRouterTests()
    fixture.setUp()
    parts = fixture.parts()
    parts[2] = ('manifest', (filename, ' ' * 32769, 'application/json'))
    with fixture.client as client:
        response = client.post('/files', headers=fixture.headers, files=parts)
    assert response.status_code == 413
    assert response.json()['code'] == 'PAYLOAD_TOO_LARGE'
    fixture.service.upload.assert_not_called()


def test_malformed_multipart_remains_422():
    fixture = router_fixtures.FileRouterTests()
    fixture.setUp()
    with fixture.client as client:
        response = client.post('/files', headers={**fixture.headers, 'Content-Type': 'multipart/form-data'},
                               content=b'invalid multipart')
    assert response.status_code == 422
    fixture.service.upload.assert_not_called()


def test_parser_closes_uploaded_files_after_size_rejection():
    fixture = router_fixtures.FileRouterTests()
    fixture.setUp()
    original, opened = formparsers.SpooledTemporaryFile, []

    def capture(*args, **kwargs):
        stream = original(*args, **kwargs)
        opened.append(stream)
        return stream

    parts = fixture.parts()
    parts[2] = ('manifest', ('manifest.json', ' ' * 32769, 'application/json'))
    with patch.object(formparsers, 'SpooledTemporaryFile', side_effect=capture), fixture.client as client:
        response = client.post('/files', headers=fixture.headers, files=parts)
    assert response.status_code == 413
    assert opened and all(stream.closed for stream in opened)


@pytest.mark.parametrize('extra_part', [False, True])
def test_truncated_multipart_is_rejected_and_all_temporary_files_close(extra_part):
    fixture = router_fixtures.FileRouterTests()
    fixture.setUp()
    request = fixture.client.build_request('POST', '/files', headers=fixture.headers, files=fixture.parts())
    content_type = request.headers['Content-Type']
    boundary = content_type.split('boundary=', 1)[1].encode('ascii')
    closing = b'--' + boundary + b'--\r\n'
    body = request.read()
    assert body.endswith(closing)
    ending = (b'--' + boundary + b'\r\nContent-Disposition: form-data; name="extra"; '
              b'filename="x"\r\n\r\npartial') if extra_part else b''
    body = body[:-len(closing)] + ending
    original, opened = formparsers.SpooledTemporaryFile, []

    def capture(*args, **kwargs):
        stream = original(*args, **kwargs)
        opened.append(stream)
        return stream

    try:
        with patch.object(formparsers, 'SpooledTemporaryFile', side_effect=capture), fixture.client as client:
            response = client.post('/files', headers={**fixture.headers, 'Content-Type': content_type}, content=body)
        assert response.status_code == 422
        assert opened and all(stream.closed for stream in opened)
        fixture.service.upload.assert_not_called()
    finally:
        for stream in opened:
            stream.close()


@pytest.fixture
def outage_client():
    db = Mock()
    app = FastAPI()
    app.include_router(auth.router)
    app.dependency_overrides[get_db] = lambda: db
    with patch.object(auth, 'login_rate_limiter', LoginRateLimiter()), \
            patch.object(auth, 'registration_rate_limiter', RegistrationRateLimiter()), \
            TestClient(app, raise_server_exceptions=False) as client:
        yield client, db


@pytest.mark.parametrize('endpoint', ['login', 'register'])
def test_initial_auth_database_outage_returns_safe_503(outage_client, endpoint):
    client, db = outage_client
    db.scalar.side_effect = SQLAlchemyError('synthetic-private-database-detail')
    with patch.object(auth, 'hash_password', return_value='synthetic-hash'):
        if endpoint == 'login':
            response = client.post('/auth/login', data={'username': 'synthetic-user', 'password': 'synthetic-pass'})
        else:
            response = client.post('/auth/register', json={'pseudonym': 'synthetic-user',
                                                          'password': 'Synthetic-Passphrase-42!'})
    assert response.status_code == 503
    assert 'synthetic-private-database-detail' not in response.text
    db.rollback.assert_called_once()
    db.commit.assert_not_called()


def test_registration_refresh_failure_does_not_claim_commit_was_undone(outage_client):
    client, db = outage_client
    db.scalar.return_value = None
    db.refresh.side_effect = SQLAlchemyError('synthetic-refresh-detail')
    with patch.object(auth, 'hash_password', return_value='synthetic-hash'), \
            patch.object(auth, 'record_audit_event'):
        response = client.post('/auth/register', json={'pseudonym': 'synthetic-user',
                                                      'password': 'Synthetic-Passphrase-42!'})
    assert response.status_code == 503
    db.commit.assert_called_once()
    assert 'synthetic-refresh-detail' not in response.text


def test_failed_rollback_does_not_leak_database_error(outage_client):
    client, db = outage_client
    db.scalar.side_effect = SQLAlchemyError('synthetic-read-detail')
    db.rollback.side_effect = SQLAlchemyError('synthetic-rollback-detail')
    response = client.post('/auth/login', data={'username': 'synthetic-user', 'password': 'synthetic-pass'})
    assert response.status_code == 503
    assert 'synthetic-' not in response.text


def test_successful_login_releases_reservation(outage_client):
    client, db = outage_client
    db.scalar.return_value = SimpleNamespace(id=uuid4(), is_active=True, auth_type=auth.AuthType.PSEUDONYM,
                                           password_hash='synthetic-hash', pseudonym='synthetic-user', role=Role.USER)
    with patch.object(auth, 'verify_password', return_value=True), \
            patch.object(auth, 'password_needs_rehash', return_value=False), \
            patch.object(auth, '_record_auth_event'):
        for _ in range(6):
            assert client.post('/auth/login', data={'username': 'synthetic-user',
                                                    'password': 'synthetic-pass'}).status_code == 200


def test_login_route_accounts_failures_once_before_throttling(outage_client):
    client, db = outage_client
    db.scalar.return_value = None
    with patch.object(auth, 'verify_password', return_value=False) as verify, \
            patch.object(auth, '_record_auth_event'):
        for _ in range(5):
            assert client.post('/auth/login', data={'username': 'synthetic-user',
                                                    'password': 'synthetic-pass'}).status_code == 401
        assert client.post('/auth/login', data={'username': 'synthetic-user',
                                                'password': 'synthetic-pass'}).status_code == 429
    assert verify.call_count == 5
