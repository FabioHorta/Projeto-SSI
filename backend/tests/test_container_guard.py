"""Offline container prerequisite checks; synthetic settings, no Docker/secrets."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from botocore.httpsession import get_cert_path

spec = importlib.util.spec_from_file_location('container_guard', Path(__file__).parents[1] / 'scripts/container_guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class ContainerGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.values = {
            'POSTGRES_DB': 'cloud_files', 'POSTGRES_USER': 'cloud_app',
            'POSTGRES_PASSWORD': 'synthetic-password', 'JWT_SECRET_KEY': 's' * 64,
            'MINIO_ACCESS_KEY': 'cloud_app_storage', 'MINIO_SECRET_KEY': 'synthetic-storage-secret',
        }
        self.fixed = {
            'POSTGRES_HOST': 'postgres', 'POSTGRES_PORT': '5432',
            'PUBLIC_ORIGIN': 'http://localhost:8000',
            'MINIO_ENDPOINT': 'https://minio:9000', 'MINIO_BUCKET': 'cloud-ciphertext',
            'MINIO_CA_BUNDLE': get_cert_path(True), 'KMS_ENDPOINT': 'https://openbao:8200',
            'KMS_CA_FILE': get_cert_path(True), 'KMS_RUNTIME_PROFILE': str(self.root / 'runtime.json'),
        }
        self.profile = {'role_id': 'synthetic-role', 'secret_id': 'synthetic-secret',
                        'secret_id_accessor': 'synthetic-accessor',
                        'policy': 'cloud-kms-runtime', 'max_ttl': 3600}
        self.write_profile()

    def write_profile(self):
        Path(self.fixed['KMS_RUNTIME_PROFILE']).write_text(json.dumps(self.profile))

    def test_source_missing_blocks_and_complete_files_pass(self):
        with self.assertRaises(guard.PrerequisiteError):
            guard.validate_source(self.root)
        for name in guard.REQUIRED_SOURCE:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('# synthetic presence fixture')
        guard.validate_source(self.root)

    def test_runtime_file_is_strict_and_not_executed(self):
        path = self.root / 'runtime.env'
        valid = '\n'.join(key + '=' + value for key, value in self.values.items())
        path.write_text(valid)
        self.assertEqual(guard.read_runtime(path), self.values)
        for suffix in ('\nPOSTGRES_USER=admin', '\nMINIO_ROOT_PASSWORD=secret', '\nexport X=1', '\nBROKEN'):
            path.write_text(valid + suffix)
            with self.assertRaises(guard.PrerequisiteError):
                guard.read_runtime(path)
        path.write_text('X=' + 's' * 17000)
        with self.assertRaises(guard.PrerequisiteError):
            guard.read_runtime(path)

    def test_optional_oidc_runtime_fields_are_explicit_and_checked(self):
        path = self.root / 'runtime.env'
        fields = self.values | {'OIDC_ENABLED': 'true', 'OIDC_ISSUER': 'https://idp.example/tenant/',
                                'OIDC_CLIENT_ID': 'synthetic-client', 'OIDC_CLIENT_SECRET': 'synthetic-oidc-secret'}
        path.write_text('\n'.join(key + '=' + value for key, value in fields.items()))
        self.assertEqual(guard.read_runtime(path), fields)

    def test_container_never_enables_password_prototype(self):
        with self.assertRaises(guard.PrerequisiteError):
            guard.validate_runtime(self.fixed | self.values | {'ALLOW_PASSWORD_PROTOTYPE': 'true'})

    def test_restricted_configuration_passes_and_bad_values_fail(self):
        values = self.fixed | self.values
        guard.validate_runtime(values)
        for key, value in [('POSTGRES_USER', 'cloud_admin'), ('POSTGRES_HOST', 'localhost'),
                           ('POSTGRES_PORT', '55432'), ('MINIO_ACCESS_KEY', 'root'),
                           ('MINIO_ENDPOINT', 'http://minio:9000'), ('KMS_ENDPOINT', 'http://openbao:8200'),
                           ('PUBLIC_ORIGIN', 'https://external.example'), ('PUBLIC_ORIGIN', 'https://localhost:8000'), ('JWT_SECRET_KEY', 'short'),
                           ('POSTGRES_PASSWORD', 'CHANGE_ME_PASSWORD')]:
            with self.subTest(key=key), self.assertRaises(guard.PrerequisiteError):
                guard.validate_runtime(values | {key: value})

    def test_missing_invalid_and_wrong_profile_fail(self):
        for change in ({'policy': 'cloud-kms-provisioner'}, {'max_ttl': 3601}, {'max_ttl': True},
                       {'secret_id': ''}, {'unexpected': 'root'}):
            Path(self.fixed['KMS_RUNTIME_PROFILE']).write_text(json.dumps(self.profile | change))
            with self.assertRaises(guard.PrerequisiteError):
                guard.validate_runtime(self.fixed | self.values)
        self.write_profile()
        for key in ('MINIO_CA_BUNDLE', 'KMS_CA_FILE', 'KMS_RUNTIME_PROFILE'):
            with self.subTest(key=key), self.assertRaises(guard.PrerequisiteError):
                guard.validate_runtime(self.fixed | self.values | {key: str(self.root / 'missing')})
        invalid = self.root / 'bad.pem'
        invalid.write_text('not a certificate')
        with self.assertRaises(guard.PrerequisiteError):
            guard.validate_runtime(self.fixed | self.values | {'MINIO_CA_BUNDLE': str(invalid)})

    def test_existing_settings_must_expose_the_agreed_values(self):
        values = self.fixed | self.values
        with self.assertRaises(guard.PrerequisiteError):
            guard.validate_settings(SimpleNamespace(), values)
        settings = SimpleNamespace(**{key.lower(): value for key, value in values.items()})
        guard.validate_settings(settings, values)
        settings.minio_endpoint = 'http://minio:9000'
        with self.assertRaises(guard.PrerequisiteError):
            guard.validate_settings(settings, values)


if __name__ == '__main__':
    unittest.main()
