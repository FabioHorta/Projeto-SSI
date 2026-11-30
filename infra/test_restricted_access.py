"""Offline checks for the provisioning boundary; no Docker required."""
import importlib.util
from pathlib import Path
import tempfile
import sys
import unittest

spec = importlib.util.spec_from_file_location("restricted", Path(__file__).with_name("restricted-access.py"))
restricted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restricted)


class RestrictedAccessTests(unittest.TestCase):
    def test_stdin_preserves_unix_newlines(self):
        result = restricted.run([sys.executable, '-c',
            'import sys; print(sys.stdin.buffer.read().hex())'], 'value\n')
        self.assertEqual(result.stdout.strip(), '76616c75650a')

    def test_environment_is_exclusive_and_independent(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".env.backend"
            restricted.create_environment(target)
            original = target.read_bytes()
            with self.assertRaises(FileExistsError):
                restricted.create_environment(target)
            self.assertEqual(original, target.read_bytes())
            values = restricted.read_environment(target)
            self.assertNotEqual(values['POSTGRES_PASSWORD'], values['MINIO_SECRET_KEY'])
            self.assertEqual(values['POSTGRES_USER'], 'cloud_app')

    def test_policy_has_no_admin_or_cross_bucket_grants(self):
        policy = restricted.storage_policy()
        statements = policy['Statement']
        actions = {action for item in statements for action in item['Action']}
        self.assertEqual(actions, {'s3:ListBucket', 's3:GetObject', 's3:PutObject', 's3:DeleteObject'})
        resources = {resource for item in statements for resource in item['Resource']}
        self.assertEqual(resources, {'arn:aws:s3:::cloud-ciphertext', 'arn:aws:s3:::cloud-ciphertext/*'})

    def test_audit_never_receives_mutation_grants(self):
        statement = restricted.grant_sql(['users', 'audit_log', 'alembic_version'])
        self.assertIn('GRANT SELECT, INSERT ON TABLE public.audit_log', statement)
        self.assertNotIn('DELETE ON TABLE public.audit_log', statement)
        self.assertNotIn('alembic_version', statement)
        self.assertNotIn('ALL TABLES', statement)

    def test_secure_ledgers_and_key_versions_do_not_receive_delete_rights(self):
        statement = restricted.grant_sql(['encrypted_files', 'encrypted_upload_operations', 'key_versions',
                                          'oidc_states', 'registration_challenges'])
        self.assertIn('GRANT SELECT, INSERT, UPDATE ON TABLE public.encrypted_files', statement)
        self.assertIn('GRANT SELECT, INSERT, UPDATE ON TABLE public.encrypted_upload_operations', statement)
        self.assertIn('GRANT SELECT, INSERT ON TABLE public.key_versions', statement)
        self.assertIn('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.oidc_states', statement)
        self.assertNotIn('DELETE ON TABLE public.encrypted_files', statement)


if __name__ == '__main__':
    unittest.main()
