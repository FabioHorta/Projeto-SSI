"""Offline staging safety tests; synthetic certificate material only."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import subprocess
import unittest
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization

spec = importlib.util.spec_from_file_location('renewal', Path(__file__).with_name('prepare-certificate-renewal.py'))
renewal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renewal)


class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'candidates'

    def test_both_services_prepare_independent_certificates_and_revalidate(self):
        ca_keys = []
        for service in ('minio', 'openbao'):
            candidate = renewal.prepare(service, self.root)
            manifest = renewal.validate(service, self.root, candidate.name)
            self.assertEqual(manifest['state'], 'prepared-not-active')
            self.assertEqual(manifest['service'], service)
            ca = x509.load_pem_x509_certificate((candidate / 'tls/ca.pem').read_bytes())
            ca_keys.append(ca.public_key().public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
            self.assertFalse((candidate / 'tls/ca.key').exists())
        self.assertNotEqual(*ca_keys)

    def test_existing_candidate_preserved_and_invalid_ids_rejected(self):
        identifier = uuid4().hex
        candidate = renewal.prepare('minio', self.root, candidate_id=identifier)
        original = (candidate / 'tls/private.key').read_bytes()
        with self.assertRaises(FileExistsError):
            renewal.prepare('minio', self.root, candidate_id=identifier)
        self.assertEqual(original, (candidate / 'tls/private.key').read_bytes())
        for identifier in ('../active', '', 'x' * 32):
            with self.subTest(identifier=identifier), self.assertRaises(ValueError):
                renewal.validate('minio', self.root, identifier)

    def test_wrong_staged_key_and_modified_manifest_fail(self):
        candidate = renewal.prepare('minio', self.root)
        server_key = candidate / 'tls/private.key'
        original = server_key.read_bytes()
        server_key.write_bytes((candidate / 'operator/ca.key').read_bytes())
        with self.assertRaises(ValueError):
            renewal.validate('minio', self.root, candidate.name)
        server_key.write_bytes(original)
        path = candidate / 'PREPARED.json'
        manifest = json.loads(path.read_text())
        manifest['ca_certificate_sha256'] = '0' * 64
        path.write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            renewal.validate('minio', self.root, candidate.name)

    def test_incomplete_candidate_is_not_accepted(self):
        identifier = uuid4().hex
        (self.root / 'minio' / identifier).mkdir(parents=True)
        with self.assertRaises((ValueError, OSError)):
            renewal.validate('minio', self.root, identifier)

    def test_staged_junction_or_symlink_paths_are_rejected_before_reading(self):
        # Junctions work without symlink privilege on Windows. Targets are only
        # synthetic directories in this test's temp root; unlink is nonrecursive.
        for relative in ('tls', 'operator', 'tls/private.key', 'operator/ca.key', 'PREPARED.json'):
            with self.subTest(relative=relative):
                candidate = self.root / 'minio' / uuid4().hex
                candidate.mkdir(parents=True)
                target = Path(self.temp.name) / uuid4().hex
                target.mkdir()
                link = candidate / relative
                link.parent.mkdir(parents=True, exist_ok=True)
                if os.name == 'nt':
                    script = ('$v=[Console]::In.ReadToEnd() | ConvertFrom-Json; '
                              'New-Item -ItemType Junction -Path $v.link -Target $v.target -ErrorAction Stop | Out-Null')
                    result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                        input=json.dumps({'link': str(link), 'target': str(target)}).encode(),
                        capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, 0, 'Synthetic junction creation failed.')
                else:
                    link.symlink_to(target, target_is_directory=True)
                try:
                    with self.assertRaisesRegex(ValueError, 'junctions/symlinks'):
                        if relative == 'PREPARED.json':
                            renewal.validate('minio', self.root, candidate.name)
                        else:
                            renewal.material_manifest('minio', candidate)
                finally:
                    if os.name == 'nt':
                        os.rmdir(link)  # Remove only the junction, never its target.
                    else:
                        link.unlink()
                self.assertTrue(target.is_dir())
