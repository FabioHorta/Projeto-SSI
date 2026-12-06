"""Offline deployment boundary tests: never build/start Docker or read credentials."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class BackendContainerConfigTests(unittest.TestCase):
    def setUp(self):
        self.backend = yaml.safe_load((ROOT / 'compose.yaml').read_text())['services']['backend']

    def test_local_opt_in_and_runtime_limits(self):
        self.assertEqual(self.backend['profiles'], ['backend'])
        self.assertEqual(self.backend['ports'], ['127.0.0.1:8000:8000'])
        self.assertEqual(self.backend['user'], '10001:10001')
        self.assertTrue(self.backend['read_only'])
        self.assertEqual(self.backend['cap_drop'], ['ALL'])
        self.assertIn('no-new-privileges:true', self.backend['security_opt'])
        self.assertEqual(self.backend['mem_limit'], '512m')
        self.assertEqual(self.backend['pids_limit'], 128)
        self.assertEqual(self.backend['cpus'], 1.0)
        self.assertIn('noexec', self.backend['tmpfs'][0])
        self.assertEqual(self.backend['networks'], ['storage', 'kms'])
        self.assertNotIn('network_mode', self.backend)

    def test_only_individual_public_cas_and_runtime_files_mounted(self):
        mounts = self.backend['volumes']
        self.assertEqual({item['source'] for item in mounts}, {
            './secrets/backend/runtime.env', './secrets/minio/tls/ca.pem',
            './secrets/openbao/tls/ca.pem', './secrets/openbao/workloads/runtime.json'})
        self.assertTrue(all(item['read_only'] and not item['bind']['create_host_path'] for item in mounts))
        self.assertNotIn('env_file', self.backend)
        env = self.backend['environment']
        self.assertNotIn('POSTGRES_PASSWORD', env)
        self.assertNotIn('MINIO_ROOT_PASSWORD', env)
        self.assertEqual(env['MINIO_ENDPOINT'], 'https://minio:9000')

    def test_build_context_and_explicit_copy_exclude_root_secrets(self):
        self.assertEqual(self.backend['build']['context'], './backend')
        dockerfile = (ROOT / 'backend/Dockerfile').read_text()
        self.assertIn('@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b', dockerfile)
        copies = [line for line in dockerfile.splitlines() if line.startswith('COPY ')]
        self.assertEqual(copies, ['COPY requirements.txt requirements-storage.txt ./',
                                  'COPY app/ ./app/',
                                 'COPY scripts/container_guard.py scripts/run_lifecycle_worker.py scripts/recover_audit.py ./scripts/'])
        self.assertNotIn('!app/**\n', (ROOT / 'backend/.dockerignore').read_text())
        self.assertIn('!app/**/*.py', (ROOT / 'backend/.dockerignore').read_text())


if __name__ == '__main__':
    unittest.main()
