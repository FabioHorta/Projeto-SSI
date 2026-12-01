"""Default-deny runtime configuration and real route assembly without external services."""

from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.config import Settings, settings
from app.main import create_app
from app.auth.session_dependencies import get_file_session_context, get_session_context


def test_default_app_has_oidc_files_and_no_password_prototype(monkeypatch):
    monkeypatch.setattr(settings, "allow_password_prototype", False)
    paths = set(create_app().openapi()["paths"])
    assert {
        "/auth/oidc/login",
        "/auth/callback",
        "/auth/keys/challenge",
        "/files",
        "/files/{file_id}/content",
        "/uploads/{operation_id}",
    } <= paths
    assert "/auth/login" not in paths and "/auth/register" not in paths


def test_prototype_auth_requires_explicit_flag(monkeypatch):
    monkeypatch.setattr(settings, "allow_password_prototype", True)
    assert "/auth/login" in create_app().openapi()["paths"]


def test_unconfigured_oidc_and_authenticated_files_fail_closed(monkeypatch):
    monkeypatch.setattr(settings, "oidc_enabled", False)
    monkeypatch.setattr(settings, "file_service_enabled", False)
    app = create_app()
    session = SimpleNamespace(user=SimpleNamespace(id=uuid4()))
    app.dependency_overrides[get_session_context] = lambda: session
    app.dependency_overrides[get_file_session_context] = lambda: session  # keys and route audit checked elsewhere
    with TestClient(app) as client:
        assert client.get("/auth/oidc/login", follow_redirects=False).status_code == 503
        result = client.get("/files")
    assert result.status_code == 503
    assert result.json()["code"] == "SERVICE_UNAVAILABLE"


def test_files_reject_unauthenticated_before_building_service(monkeypatch):
    monkeypatch.setattr(settings, "file_service_enabled", False)
    with TestClient(create_app()) as client:
        response = client.get("/files")
    assert response.status_code == 401
    assert response.json()["code"] == "AUTH_REQUIRED"


def test_settings_do_not_implicitly_load_root_administrator_env():
    assert Settings.model_config["env_file"] is None


def test_final_me_route_uses_cookie_session_not_legacy_bearer(monkeypatch):
    monkeypatch.setattr(settings, "allow_password_prototype", False)
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/auth/me").status_code == 401
        owner = uuid4()
        app.dependency_overrides[get_session_context] = lambda: SimpleNamespace(
            user=SimpleNamespace(id=owner, pseudonym=None, role="USER"), csrf_token="synthetic-csrf"
        )
        response = client.get("/auth/me")
    assert response.status_code == 200 and response.json()["id"] == str(owner)
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "changes",
    [
        {"oidc_enabled": True},
        {"file_service_enabled": True},
        {"public_origin": "https://user:password@example.invalid"},
        {"public_origin": "http://remote.example.invalid"},
    ],
)
def test_unsafe_or_incomplete_runtime_configuration_is_rejected(changes):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **changes)


@pytest.mark.parametrize("path", ["/auth/anonymous/challenge", "/auth/anonymous/login", "/auth/anonymous/invitations", "/auth/future-route"])
def test_all_auth_routes_reject_oversized_bodies(path):
    with TestClient(create_app()) as client:
        response = client.post(path, content=b"x" * (16 * 1024 + 1))
    assert response.status_code == 413
