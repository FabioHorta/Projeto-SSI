"""Read-only audit API tests; SQLite projections never connect to the application DB."""
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.auth.session_dependencies import get_session_context
from app.db import get_db
from app.main import create_app
from app.models import Role


@pytest.fixture
def audit_client():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    user_id = uuid4()
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT, username TEXT, pseudonym TEXT, is_active BOOLEAN)"))
        conn.execute(text("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, event_timestamp DATETIME, actor_id TEXT, action TEXT, resource_type TEXT, resource_id TEXT, outcome TEXT)"))
        conn.execute(text("INSERT INTO users VALUES (:id, 'ADMIN', 'alice', NULL, 1)"), {"id": user_id.hex})
        for number in range(1, 5):
            conn.execute(text("INSERT INTO audit_log VALUES (:id, :time, :actor, 'file.read', 'file', NULL, 'SUCCESS')"),
                         {"id": number, "time": datetime.now(timezone.utc).isoformat(), "actor": user_id.hex})
    application = create_app()
    def database():
        with Session(engine) as db:
            yield db
    loaded = SimpleNamespace(user=SimpleNamespace(id=user_id, role=Role.ADMIN))
    application.dependency_overrides[get_db] = database
    application.dependency_overrides[get_session_context] = lambda: loaded
    with TestClient(application) as client:
        yield client, engine, user_id, application
    engine.dispose()


def test_audit_denies_users_and_rechecks_role_after_session_was_loaded(audit_client):
    client, engine, user_id, application = audit_client
    for role in ["USER", "AUDITOR", "ADMIN", "USER"]:
        with engine.begin() as conn:
            conn.execute(text("UPDATE users SET role=:role WHERE id=:id"), {"role": role, "id": user_id.hex})
        response = client.get("/audit/events")
        assert response.status_code == (200 if role in {"ADMIN", "AUDITOR"} else 403)
    application.dependency_overrides.pop(get_session_context)
    assert client.get("/audit/events").status_code == 401


def test_audit_projects_safe_fields_and_uses_descending_bounded_cursor(audit_client):
    client, _, _, _ = audit_client
    response = client.get("/audit/events?limit=2")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    first = response.json()
    assert [row["id"] for row in first["events"]] == [4, 3]
    assert first["next_before_id"] == 3
    assert set(first["events"][0]) == {"id", "timestamp", "actor", "action", "resource_type", "resource_id", "outcome"}
    assert first["events"][0]["actor"] == "alice"
    second = client.get("/audit/events?limit=2&before_id=3").json()
    assert [row["id"] for row in second["events"]] == [2, 1]
    assert second["next_before_id"] is None
    for query in ["limit=101", "limit=0", "before_id=0", "before_id=invalid", "before_id=9223372036854775808"]:
        assert client.get("/audit/events?" + query).status_code == 422


def test_audit_does_not_expose_email_like_usernames_and_inactive_roles(audit_client):
    client, engine, _, _ = audit_client
    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET username='private@example.test'"))
    assert client.get("/audit/events").json()["events"][0]["actor"] == "Institutional account"
    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET is_active=0"))
    assert client.get("/audit/events").status_code == 403
