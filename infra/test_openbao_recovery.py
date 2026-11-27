"""Offline checks for least-privilege recovery; no service or secret access."""
import base64
import importlib.util
from pathlib import Path
import unittest
import tempfile
from unittest.mock import Mock, patch
import json

spec = importlib.util.spec_from_file_location('kms_recovery', Path(__file__).with_name('openbao-recovery.py'))
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


class RecoveryTests(unittest.TestCase):
    def test_policy_has_only_exact_recovery_and_self_paths(self):
        policy = recovery.recovery_policy()
        self.assertNotIn('*', policy)
        self.assertNotIn('transit/', policy)
        self.assertNotIn('auth/token/create', policy)
        self.assertIn('sys/generate-root-token/attempt', policy)
        self.assertIn('sys/generate-root-token/update', policy)
        self.assertIn('auth/token/revoke-self', policy)

    def test_role_limits_tokens_and_requires_secret(self):
        config = recovery.role_configuration()
        self.assertTrue(config['bind_secret_id'])
        self.assertTrue(config['token_no_default_policy'])
        self.assertEqual(config['token_explicit_max_ttl'], 600)
        self.assertEqual(config['token_ttl'], 600)
        self.assertEqual(config['secret_id_ttl'], 0)
        self.assertEqual(config['token_policies'], ['kms-recovery-only'])

    def test_otp_decode_is_exact_and_rejects_wrong_lengths(self):
        token, otp = b'synthetic-token', 'ABCDEFGHIJKLMNO'
        encoded = base64.b64encode(bytes(a ^ b for a, b in zip(token, otp.encode()))).decode()
        self.assertEqual(recovery.decode_token(encoded, otp), token.decode())
        with self.assertRaises(ValueError):
            recovery.decode_token(encoded, 'short')

    def test_generation_response_supports_actual_api_envelope(self):
        payload = {'nonce': 'synthetic-nonce', 'required': 2, 'started': True}
        self.assertEqual(recovery.generation_data({'data': payload}), payload)
        self.assertEqual(recovery.generation_data(payload), payload)

    def test_failed_maintenance_callback_still_revokes_temporary_root(self):
        raw, otp = b'synthetic-root', 'A' * len(b'synthetic-root')
        encoded = base64.b64encode(bytes(a ^ b for a, b in zip(raw, otp.encode()))).decode()
        calls, updates, root_revoked = [], [0], [False]
        def call(method, path, payload=None, token=None, expected=(200, 204)):
            calls.append((method, path, token))
            if path.endswith('/login'):
                return 200, {'auth': {'client_token': 'synthetic-session',
                    'policies': [recovery.POLICY], 'lease_duration': 600}}
            if path.endswith('/attempt'):
                if method == 'GET':
                    return 200, {'data': {'started': False}}
                return 200, {'data': {'nonce': 'synthetic-nonce', 'otp': otp, 'required': 2}}
            if path.endswith('/update'):
                updates[0] += 1
                return 200, {'data': {'complete': updates[0] == 2, 'encoded_token': encoded}}
            if path == 'auth/token/revoke-self':
                if token == raw.decode():
                    root_revoked[0] = True
                return 204, {}
            if path == 'auth/token/lookup-self':
                return (403, {}) if root_revoked[0] else (200, {'data': {'policies': ['root']}})
            return 403, {}
        def fail(api, token):
            raise RuntimeError('synthetic maintenance failure')
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            profile = directory / 'profile.json'
            profile.write_text(json.dumps({'role_id': 'synthetic', 'secret_id': 'synthetic'}))
            with patch.object(recovery, 'PROFILE', profile), \
                 patch.object(recovery, 'JOURNAL', directory / 'journal.json'), \
                 patch.object(recovery, 'TEMP_ROOT', directory / 'root.token'), \
                 patch.object(recovery, 'share', return_value='synthetic-share'):
                with self.assertRaisesRegex(RuntimeError, 'synthetic maintenance failure'):
                    recovery.verify(Mock(call=call), local=True, action=fail)
                self.assertFalse((directory / 'root.token').exists())
                self.assertFalse((directory / 'journal.json').exists())
        self.assertTrue(root_revoked[0])
        self.assertIn(('POST', 'auth/token/revoke-self', 'synthetic-session'), calls)


if __name__ == '__main__':
    unittest.main()
