"""Unit tests use synthetic configuration and mocked, read-only probes."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('diagnostic', Path(__file__).with_name('check-environment.py'))
diagnostic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagnostic)


class EnvironmentTests(unittest.TestCase):
    def test_generated_format_and_quotes(self):
        values = diagnostic.parse_env('A=example\nB="with spaces"\nC=\'literal\'\n# comment\n')
        self.assertEqual(values, {'A': 'example', 'B': 'with spaces', 'C': 'literal'})

    def test_unsupported_and_duplicate_configuration_rejected(self):
        for content in ('A=1\nA=2', 'not an assignment', 'A=${OTHER}', 'A="unfinished'):
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    diagnostic.parse_env(content)

    def test_ps_array_and_ndjson(self):
        service = {'Service': 'postgres', 'State': 'running', 'Health': 'healthy'}
        import json
        for text in (json.dumps([service]), json.dumps(service), json.dumps(service) + '\n' + json.dumps(service)):
            self.assertTrue(diagnostic.parse_services(text))
        with self.assertRaises(ValueError):
            diagnostic.parse_services('not JSON')

    def test_stopped_unhealthy_or_absent_service_fails(self):
        for rows in ([], [{'Service': 'postgres', 'State': 'exited', 'Health': ''}],
                     [{'Service': 'postgres', 'State': 'running', 'Health': 'unhealthy'}]):
            self.assertFalse(diagnostic.service_healthy(rows, 'postgres'))
        self.assertTrue(diagnostic.service_healthy(
            [{'Service': 'postgres', 'State': 'running', 'Health': 'healthy'}], 'postgres'))

    def test_command_errors_do_not_expose_output(self):
        for exc in (FileNotFoundError(), PermissionError(), subprocess.TimeoutExpired(['docker'], 15)):
            with patch.object(diagnostic.subprocess, 'run', side_effect=exc):
                self.assertIsNone(diagnostic.command(['docker'], Path('.'), {}))

    def test_complete_environment_and_no_secret_output(self):
        secret = 'synthetic-value-not-to-print'
        values = {key: secret for key in diagnostic.REQUIRED}
        values.update(POSTGRES_PORT='55432', MINIO_API_PORT='9000', MINIO_CONSOLE_PORT='9001')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env').write_text('\n'.join(k + '=' + v for k, v in values.items()))
            (root / 'compose.yaml').write_text('name: synthetic\n')
            def probe(args, *_):
                if args[0] == 'git':
                    return subprocess.CompletedProcess(args, 0, '', '')
                if args[1] == 'info':
                    return subprocess.CompletedProcess(args, 0, 'linux', '')
                if 'ps' in args:
                    return subprocess.CompletedProcess(args, 0,
                        '[{"Service":"postgres","State":"running","Health":"healthy"},'
                        '{"Service":"minio","State":"running","Health":"healthy"}]', '')
                return subprocess.CompletedProcess(args, 0, '', '')
            with patch.object(diagnostic, 'command', side_effect=probe), \
                 patch.object(diagnostic.socket, 'create_connection'):
                rows = diagnostic.check_environment(root, 2)
            self.assertFalse(any(status == 'FAIL' for status, _ in rows))
            self.assertNotIn(secret, repr(rows))

    def test_missing_env_still_reports_without_exception(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(diagnostic, 'command', return_value=None):
            rows = diagnostic.check_environment(Path(directory), 2)
            self.assertTrue(any(status == 'FAIL' for status, _ in rows))

    def test_invalid_ports_never_probed(self):
        self.assertIsNone(diagnostic.port_number('0'))
        self.assertIsNone(diagnostic.port_number('65536'))
        self.assertIsNone(diagnostic.port_number('invalid'))
        self.assertEqual(diagnostic.port_number('9000'), 9000)

    def test_tracked_env_and_closed_ports_are_failures(self):
        values = {key: 'synthetic' for key in diagnostic.REQUIRED}
        values.update(POSTGRES_PORT='55432', MINIO_API_PORT='9000', MINIO_CONSOLE_PORT='9001')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '.env').write_text('\n'.join(k + '=' + v for k, v in values.items()))
            def probe(args, *_):
                if args[:2] == ['git', 'ls-files']:
                    return subprocess.CompletedProcess(args, 0, '.env\n', '')
                return subprocess.CompletedProcess(args, 1, 'sensitive error output', '')
            with patch.object(diagnostic, 'command', side_effect=probe), \
                 patch.object(diagnostic.socket, 'create_connection', side_effect=OSError):
                rows = diagnostic.check_environment(root, 2)
            self.assertIn(('FAIL', 'Local credentials/runtime paths contain tracked files.'), rows)
            self.assertIn(('FAIL', 'POSTGRES_PORT does not accept a local TCP connection.'), rows)
            self.assertNotIn('sensitive error output', repr(rows))

    def test_invalid_timeout(self):
        for value in ('0', '-1', 'nan', 'inf'):
            with self.assertRaises(Exception):
                diagnostic.positive_timeout(value)


if __name__ == '__main__':
    unittest.main()
