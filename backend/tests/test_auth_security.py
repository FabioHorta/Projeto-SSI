import json
import unittest
from unittest.mock import patch

from argon2 import PasswordHasher
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from app.auth.errors import sanitized_validation_error
from app.auth.schemas import RegisterRequest
from app.auth.security import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PasswordPolicyError,
    hash_password,
    password_needs_rehash,
    verify_password,
)
from app.main import app as application


def _build_validation_test_app() -> FastAPI:
    test_app = FastAPI()
    test_app.add_exception_handler(RequestValidationError, sanitized_validation_error)

    @test_app.post("/register")
    async def register(payload: RegisterRequest) -> dict[str, bool]:
        return {"ok": True}

    return test_app


async def _asgi_post_json(app: FastAPI, path: str, payload: dict[str, str]):
    request_body = json.dumps(payload).encode("utf-8")
    messages = []
    body_sent = False

    async def receive():
        nonlocal body_sent
        if body_sent:
            return {"type": "http.disconnect"}
        body_sent = True
        return {"type": "http.request", "body": request_body, "more_body": False}

    async def send(message):
        messages.append(message)

    encoded_path = path.encode("ascii")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": encoded_path,
        "query_string": b"",
        "root_path": "",
        "headers": [(b"content-type", b"application/json")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    status = next(message["status"] for message in messages if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"")
        for message in messages
        if message["type"] == "http.response.body"
    )
    return status, response_body


class PasswordSecurityTests(unittest.TestCase):
    def test_hash_verifies_correct_password_and_rejects_wrong_password(self):
        password = "this is a strong passphrase"
        password_hash = hash_password(password)

        self.assertTrue(password_hash.startswith("$argon2id$"))
        self.assertTrue(verify_password(password, password_hash))
        self.assertFalse(verify_password("a different passphrase", password_hash))

    def test_absent_malformed_and_oversized_credentials_fail_safely(self):
        self.assertFalse(verify_password("candidate-password", None))
        self.assertFalse(verify_password("candidate-password", "not-an-argon-hash"))
        self.assertFalse(verify_password("x" * (MAX_PASSWORD_LENGTH + 1), None))

    def test_missing_hash_still_runs_argon_verification(self):
        from app.auth import security

        real_hasher = security._password_hasher

        class HasherSpy:
            verify_calls = 0

            def verify(self, password_hash: str, password: str) -> bool:
                self.verify_calls += 1
                return real_hasher.verify(password_hash, password)

        spy = HasherSpy()
        with patch.object(security, "_password_hasher", spy):
            self.assertFalse(verify_password("candidate-password", None))

        self.assertEqual(spy.verify_calls, 1)

    def test_password_length_boundaries(self):
        for length in (MIN_PASSWORD_LENGTH - 1, MAX_PASSWORD_LENGTH + 1):
            with self.subTest(length=length), self.assertRaises(PasswordPolicyError):
                hash_password("x" * length)

        for length in (MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH):
            with self.subTest(length=length):
                self.assertTrue(hash_password("x" * length).startswith("$argon2id$"))

    def test_each_hash_uses_a_fresh_salt(self):
        password = "this is a strong passphrase"
        self.assertNotEqual(hash_password(password), hash_password(password))

    def test_weak_hash_needs_rehash(self):
        password = "this is a strong passphrase"
        weak_hash = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(password)
        self.assertTrue(password_needs_rehash(weak_hash))

    def test_unicode_password_is_normalized_consistently(self):
        composed = "é" + ("x" * 14)
        decomposed = "e\u0301" + ("x" * 14)
        password_hash = hash_password(composed)
        self.assertTrue(verify_password(decomposed, password_hash))

    def test_small_common_password_denylist(self):
        with self.assertRaises(PasswordPolicyError):
            hash_password("passwordpassword")


class RegistrationSchemaTests(unittest.TestCase):
    def test_reserved_pseudonym_is_rejected_case_insensitively(self):
        with self.assertRaises(ValidationError):
            RegisterRequest(pseudonym="Admin", password="this is a strong passphrase")


class ValidationResponseTests(unittest.IsolatedAsyncioTestCase):
    def test_production_app_registers_sanitized_validation_handler(self):
        self.assertIs(
            application.exception_handlers[RequestValidationError],
            sanitized_validation_error,
        )

    async def test_422_response_does_not_echo_password(self):
        secret = "MY-SECRET-10"
        status, raw_response = await _asgi_post_json(
            _build_validation_test_app(),
            "/register",
            {"pseudonym": "valid_user", "password": secret},
        )

        response_text = raw_response.decode("utf-8")
        response = json.loads(response_text)
        self.assertEqual(status, 422)
        self.assertNotIn(secret, response_text)
        self.assertNotIn('"input"', response_text)
        self.assertEqual(response["detail"][0]["msg"], "Dados inválidos.")


if __name__ == "__main__":
    unittest.main()
