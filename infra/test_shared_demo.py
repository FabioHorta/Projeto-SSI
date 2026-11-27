"""Synthetic tests for the approved shared ingress and authentication-only runtime."""

import importlib.util
from pathlib import Path
import unittest
import tempfile
import json
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SharedDemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = load(ROOT / "infra/shared_demo_config.py", "shared_demo_config_test")
        cls.guard = load(ROOT / "backend/scripts/shared_demo_guard.py", "shared_demo_guard_test")

    def values(self):
        return {
            "PUBLIC_ORIGIN": "https://demo.ngrok-free.dev",
            "POSTGRES_PASSWORD": "a" * 64,
            "JWT_SECRET_KEY": "b" * 64,
            "OIDC_CLIENT_ID": "ssi-shared-demo",
            "OIDC_CLIENT_SECRET": "c" * 64,
        }

    def test_origin_is_an_exact_https_dns_origin(self):
        self.assertEqual(self.config.checked_origin("https://demo.ngrok-free.dev"), "https://demo.ngrok-free.dev")
        for value in (
            "http://example.com",
            "https://user:password@example.com",
            "https://example.com/x",
            "https://example.com?x=1",
            "https://example.com\nmalicious",
            "https://localhost",
            "https://127.0.0.1",
            "https://example.com:8443",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.config.checked_origin(value)

    def test_proxy_enforces_host_tls_and_sanitized_forwarding(self):
        text = self.config.nginx_config("https://demo.ngrok-free.dev")
        for required in (
            "server_name demo.ngrok-free.dev;",
            "proxy_ssl_verify on;",
            "proxy_ssl_name localhost;",
            "access_log off;",
            "proxy_set_header X-Forwarded-For $verified_client_ip;",
            "proxy_set_header X-Forwarded-Proto https;",
        ):
            self.assertIn(required, text)
        self.assertNotIn("proxy_ssl_verify off", text)
        self.assertNotIn("$http_x_forwarded_for", text)
        self.assertIn("limit_req zone=demo_auth", text)
        self.assertIn("proxy_cookie_flags authentik_session secure httponly", text)
        self.assertIn("proxy_cookie_flags authentik_csrf secure samesite=lax;", text)
        self.assertNotIn("proxy_cookie_flags authentik_csrf secure httponly", text)
        policy = self.config.traffic_policy()["on_http_request"][0]["actions"]
        self.assertEqual(policy[0]["type"], "remove-headers")
        self.assertIn("x-ssi-client-ip", policy[0]["config"]["headers"])
        self.assertEqual(policy[1]["config"]["headers"]["x-ssi-client-ip"], "${conn.client_ip}")

    def test_proxy_rejects_management_and_unexpected_public_paths(self):
        text = self.config.nginx_config("https://demo.ngrok-free.dev")
        for denied in ("/identity/if/admin", "/identity/api/v3/core/users", "/docs", "/health/db"):
            self.assertFalse(self.config.public_path(denied, "GET"))
        for allowed in (
            "/",
            "/auth/oidc/login",
            "/auth/callback",
            "/auth/session",
            "/identity/application/o/ssi-shared-demo/.well-known/openid-configuration",
        ):
            self.assertTrue(self.config.public_path(allowed, "GET"))
        for encoded in ("/identity/%69f/admin/", "/identity/if/../if/admin/", "//identity/if/admin/"):
            self.assertFalse(self.config.public_path(encoded, "GET"))
        self.assertIn("location / { return 404; }", text)

    def test_static_module_loading_does_not_share_the_auth_connection_cap(self):
        text = self.config.nginx_config("https://demo.ngrok-free.dev")
        server_prefix = text.split("location = / {", 1)[0]
        self.assertNotIn("limit_conn demo_connections 20;", server_prefix)
        assets = text.split("location ~ ^/identity/static/", 1)[1]
        self.assertNotIn("limit_conn demo_connections 20;", assets)
        self.assertIn("limit_req zone=demo_assets", assets)
        self.assertIn("limit_conn demo_connections 20;", text)

    def test_demo_runtime_forces_safe_flags_and_scoped_database(self):
        values = self.guard.validate_values(self.values())
        self.assertEqual(values["POSTGRES_USER"], "cloud_demo_app")
        self.assertEqual(values["POSTGRES_DB"], "cloud_shared_demo")
        self.assertEqual(values["FILE_SERVICE_ENABLED"], "false")
        self.assertEqual(values["ALLOW_PASSWORD_PROTOTYPE"], "false")
        self.assertEqual(values["OIDC_ISSUER"], "https://demo.ngrok-free.dev/identity/application/o/ssi-shared-demo/")

    def test_runtime_refuses_unknown_admin_or_incomplete_fields(self):
        for changed in (
            {"MINIO_ROOT_PASSWORD": "operator-only"},
            {"POSTGRES_USER": "postgres"},
            {"PUBLIC_ORIGIN": "http://localhost:8000"},
            {"OIDC_CLIENT_SECRET": ""},
        ):
            values = self.values() | changed
            with self.subTest(changed=list(changed)), self.assertRaises(ValueError):
                self.guard.validate_values(values)

    def test_secret_material_is_exclusive_and_origin_cannot_be_replaced(self):
        import shared_demo_material

        tool = shared_demo_material.helpers()
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(
                tool, "protect_directory", side_effect=lambda path: path.mkdir(parents=True, exist_ok=True)
            ):
                with patch.object(shared_demo_material, "helpers", return_value=tool):
                    directory = shared_demo_material.prepare(temporary, "https://demo.ngrok-free.dev")
                    original = (directory / "backend.env").read_bytes()
                    shared_demo_material.prepare(temporary, "https://demo.ngrok-free.dev")
                    self.assertEqual(original, (directory / "backend.env").read_bytes())
                    with self.assertRaises(ValueError):
                        shared_demo_material.prepare(temporary, "https://other.ngrok-free.dev")
                    self.assertEqual(original, (directory / "backend.env").read_bytes())

    def test_interrupted_public_verification_stops_the_owned_tunnel(self):
        module = load(ROOT / "infra/shared-demo.py", "shared_demo_cli_test")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = root / "secrets/shared-demo"
            settings.mkdir(parents=True)
            (settings / "prepared.json").write_text(json.dumps({"origin": "https://demo.ngrok-free.dev"}))
            state = root / ".tools/shared-demo-process"
            state.mkdir(parents=True)
            (state / "state.json").write_text(
                json.dumps({"running": True, "instance": "test-instance", "heartbeat": time.time(), "endpoint_confirmed": True, "reported_origin": "https://demo.ngrok-free.dev"})
            )
            with (
                patch("sys.argv", ["shared-demo.py", "start", "--workspace", str(root)]),
                patch.object(module, "private_probe"),
                patch.object(module, "start", return_value="test-instance"),
                patch.object(module, "check_http", side_effect=KeyboardInterrupt),
                patch.object(module, "stop") as stop,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    module.main()
                stop.assert_called_once_with(root)

    def test_unconfirmed_endpoint_cannot_pass_public_verification(self):
        module = load(ROOT / "infra/shared-demo.py", "shared_demo_cli_unconfirmed_test")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = root / "secrets/shared-demo"
            settings.mkdir(parents=True)
            (settings / "prepared.json").write_text(json.dumps({"origin": "https://demo.ngrok-free.dev"}))
            state = root / ".tools/shared-demo-process"
            state.mkdir(parents=True)
            (state / "state.json").write_text(json.dumps({
                "running": True, "instance": "test-instance", "heartbeat": time.time(),
                "endpoint_confirmed": False, "reported_origin": "https://other.ngrok-free.dev",
            }))
            with (
                patch("sys.argv", ["shared-demo.py", "start", "--workspace", str(root)]),
                patch.object(module, "private_probe"),
                patch.object(module, "start", return_value="test-instance"),
                patch.object(module.time, "sleep"),
                patch.object(module, "check_http", return_value={}) as check,
                patch.object(module, "stop") as stop,
            ):
                with self.assertRaises(RuntimeError):
                    module.main()
                check.assert_not_called()
                stop.assert_called_once_with(root)

    def test_worker_ownership_uses_instance_id_not_windows_launcher_pid(self):
        import shared_demo_tunnel
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(shared_demo_tunnel.subprocess, "Popen", return_value=SimpleNamespace(pid=123)) as launch:
                instance = shared_demo_tunnel.start(Path(temporary))
            self.assertRegex(instance, r"^[0-9a-f]{32}$")
            command = launch.call_args.args[0]
            self.assertEqual(command[command.index("--instance") + 1], instance)


    def test_identity_secrets_travel_only_in_stdin(self):
        import shared_demo_control
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'tls').mkdir()
            (directory / 'backend.env').write_text('PUBLIC_ORIGIN=https://demo.ngrok-free.dev\nOIDC_CLIENT_SECRET=synthetic-secret\n')
            (directory / 'account.json').write_text(json.dumps({'password': 'synthetic-password'}))
            for purpose in ('tls', 'oidc'):
                (directory / f'tls/{purpose}.pem').write_text('synthetic public certificate')
                (directory / f'tls/{purpose}.key').write_text('synthetic private material')
            with patch.object(shared_demo_control, 'run', return_value='SSI_DEMO_RESULT={"provider_id":1}') as run:
                shared_demo_control.configure_identity(directory)
            self.assertNotIn('synthetic-secret', repr(run.call_args.args))
            self.assertNotIn('synthetic-password', repr(run.call_args.args))
            self.assertNotIn('synthetic private material', repr(run.call_args.args))
            self.assertIn('synthetic-secret', run.call_args.kwargs['input'])
            self.assertNotIn('synthetic-secret', (directory / 'identity.json').read_text())

    def test_rollback_restores_only_recorded_identity_and_preserves_data(self):
        import shared_demo_control
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'identity.json').write_text(json.dumps({'brand_id': 'synthetic-brand'}))
            with patch.object(shared_demo_control, 'run', side_effect=['SSI_DEMO_ROLLBACK_OK', '']) as run:
                shared_demo_control.rollback_identity(directory, directory)
            self.assertIn('brand_id', run.call_args_list[0].kwargs['input'])
            command = run.call_args_list[1].args[0]
            self.assertEqual(command[-2:], ['authentik-server', 'authentik-worker'])
            self.assertNotIn('down', command)
            self.assertNotIn('-v', command)

    def test_foreign_container_project_is_not_adopted(self):
        import shared_demo_control
        with patch.object(shared_demo_control, 'compose', return_value='synthetic-id'), \
                patch.object(shared_demo_control, 'run', return_value=json.dumps([
                    {'Config': {'Labels': {'com.docker.compose.project': 'unrelated-project'}}}])):
            with self.assertRaises(RuntimeError):
                shared_demo_control.validate_owned_container(Path('.'), 'demo-db')


if __name__ == "__main__":
    unittest.main()
