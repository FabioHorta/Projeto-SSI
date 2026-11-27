"""Offline checks for local KMS setup and operator safety boundaries."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import json
from unittest.mock import Mock
from uuid import uuid4

from cryptography import x509

spec = importlib.util.spec_from_file_location('kms_operator', Path(__file__).with_name('openbao.py'))
kms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kms)


class OpenBaoTests(unittest.TestCase):
    def test_certificates_cover_host_and_container_and_preserve_secrets(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'protected'
            kms.create_tls(target)
            cert = x509.load_pem_x509_certificate((target / 'tls/server.pem').read_bytes())
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(set(sans.get_values_for_type(x509.DNSName)), {'localhost', 'openbao'})
            self.assertEqual([str(ip) for ip in sans.get_values_for_type(x509.IPAddress)], ['127.0.0.1'])
            key = (target / 'tls/server.key').read_bytes()
            with self.assertRaises(FileExistsError):
                kms.create_tls(target)
            self.assertEqual(key, (target / 'tls/server.key').read_bytes())
            self.assertTrue((target / 'operator/ca.key').exists())
            self.assertFalse((target / 'tls/ca.key').exists())

    def test_secret_writes_are_exclusive(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'secret'
            kms.write_secret(path, b'original')
            with self.assertRaises(FileExistsError):
                kms.write_secret(path, b'changed')
            self.assertEqual(path.read_bytes(), b'original')

    def test_deletion_policy_is_exact_and_does_not_cover_subpaths(self):
        name = 'file-' + str(uuid4())
        policy = kms.deletion_policy(name)
        self.assertEqual(policy, f'path "transit/keys/{name}" {{ capabilities = ["delete"] }}')
        self.assertNotIn('*', policy)
        self.assertNotIn('soft-delete', policy)
        with self.assertRaises(ValueError):
            kms.deletion_policy('file-*/config')

    def test_runtime_has_no_create_or_administration(self):
        policy = kms.runtime_policy('file-' + str(uuid4()))
        self.assertNotIn('"create"', policy)
        self.assertNotIn('"delete"', policy)
        self.assertNotIn('transit/keys', policy)
        self.assertNotIn('*', policy)

    def test_client_configuration_uses_internal_https_and_escapes_data(self):
        configuration = kms.curl_configuration('POST', 'sys/unseal', {'key': 'synthetic"share'}, 'synthetic-token')
        self.assertIn('https://openbao:8200/v1/sys/unseal', configuration)
        self.assertNotIn('localhost:18200', configuration)
        self.assertIn('X-Vault-Token', configuration)
        with self.assertRaises(ValueError):
            kms.curl_configuration('GET', '../outside\nurl=bad', None, None)

    def test_operator_client_keeps_secrets_off_arguments_and_environment(self):
        reply = subprocess.CompletedProcess([], 0, b'{"initialized":false}\n200', b'')
        with patch.object(kms.subprocess, 'run', return_value=reply) as run:
            status, result = kms.Api().call('POST', 'sys/unseal', {'key': 'synthetic-share'}, 'synthetic-token')
        args = run.call_args.args[0]
        self.assertEqual(status, 200)
        self.assertFalse(result['initialized'])
        self.assertNotIn('synthetic-token', ' '.join(args))
        self.assertNotIn('synthetic-share', ' '.join(args))
        self.assertNotIn('env', run.call_args.kwargs)
        self.assertIn('--read-only', args)
        self.assertIn('no-new-privileges', args)
        self.assertNotIn('-k', args)
        self.assertNotIn('server.key', ' '.join(args))
        self.assertIn(b'synthetic-token', run.call_args.kwargs['input'])

    def test_cleanup_skips_an_already_deleted_key(self):
        victim, control = 'file-' + str(uuid4()), 'file-' + str(uuid4())
        fixture = dict(victim=victim, control=control, policies=[],
                       runtime_token='synthetic-runtime', deletion_token='synthetic-deletion')
        api = Mock()
        api.call.side_effect = lambda method, path, *a, **kw: (404 if path.endswith(victim) else 200, {})
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            (directory / 'synthetic-test.json').write_text(json.dumps(fixture))
            with patch.object(kms, 'OPERATOR', directory), patch.object(kms, 'root_token', return_value='synthetic-root'):
                kms.cleanup(api)
        operations = [(call.args[0], call.args[1]) for call in api.call.call_args_list]
        self.assertNotIn(('DELETE', 'transit/keys/' + victim), operations)

    def test_interactive_unseal_submits_only_the_hidden_share(self):
        api = Mock()
        api.call.side_effect = [(200, {'initialized': True, 'sealed': True}),
                                (200, {'sealed': True, 'progress': 1, 't': 2})]
        with patch.object(kms.getpass, 'getpass', return_value='synthetic-share'), patch.object(kms.sys.stdin, 'isatty', return_value=True):
            kms.unseal_interactive(api)
        self.assertEqual(api.call.call_args.args[:3],
                         ('POST', 'sys/unseal', {'key': 'synthetic-share'}))

    def test_interactive_unseal_never_prompts_if_already_unsealed(self):
        api = Mock()
        api.call.return_value = (200, {'initialized': True, 'sealed': False})
        with patch.object(kms.getpass, 'getpass') as prompt:
            kms.unseal_interactive(api)
        prompt.assert_not_called()

    def test_share_input_refuses_noninteractive_echo_fallback(self):
        with patch.object(kms.sys.stdin, 'isatty', return_value=False):
            with self.assertRaises(RuntimeError):
                kms.hidden_share('test')


if __name__ == '__main__':
    unittest.main()
