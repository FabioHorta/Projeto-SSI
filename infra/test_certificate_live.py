"""Docker orchestration boundary tests; never call the real Docker engine."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from certificate_live import check_live


CID = 'a' * 64


class LiveDriverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ca = Path(self.temp.name) / 'ca.pem'
        self.ca.write_text('synthetic public CA path fixture')

    def test_individual_public_mounts_and_owned_cleanup(self):
        responses = [subprocess.CompletedProcess([], 0, CID.encode(), b''),
                     subprocess.CompletedProcess([], 0, b'PASS\n', b''),
                     subprocess.CompletedProcess([], 0, b'', b'')]
        with patch('certificate_live.subprocess.run', side_effect=responses) as run:
            result = check_live('openbao', self.ca, 'b' * 64)
        self.assertEqual(result, 'PASS')
        create = run.call_args_list[0].args[0]
        self.assertIn('perdeu-se-na-cloud_kms', create)
        self.assertIn('--read-only', create)
        self.assertIn('never', create)
        self.assertIn('65532:65532', create)
        self.assertEqual(sum(value == '--mount' for value in create), 2)
        self.assertFalse(any('operator' in value or 'workloads' in value for value in create))
        self.assertEqual(run.call_args_list[-1].args[0], ['docker', 'rm', '-f', CID])

    def test_start_timeout_and_unknown_output_fail_with_cleanup(self):
        for middle in (subprocess.TimeoutExpired('docker', 15),
                       subprocess.CompletedProcess([], 1, b'PASS\n', b''),
                       subprocess.CompletedProcess([], 0, b'not a recognized outcome', b'')):
            responses = [subprocess.CompletedProcess([], 0, CID.encode(), b''), middle,
                         subprocess.CompletedProcess([], 0, b'', b'')]
            with patch('certificate_live.subprocess.run', side_effect=responses) as run:
                self.assertNotEqual(check_live('minio', self.ca, 'b' * 64), 'PASS')
            self.assertEqual(run.call_args_list[-1].args[0], ['docker', 'rm', '-f', CID])

    def test_failed_cleanup_is_not_reported_as_success(self):
        responses = [subprocess.CompletedProcess([], 0, CID.encode(), b''),
                     subprocess.CompletedProcess([], 0, b'PASS\n', b''),
                     subprocess.CompletedProcess([], 1, b'', b'')]
        with patch('certificate_live.subprocess.run', side_effect=responses):
            self.assertEqual(check_live('minio', self.ca, 'b' * 64), 'CLEANUP_UNCONFIRMED')

    def test_unknown_creation_is_cleaned_only_after_ownership_label_matches(self):
        marker = 'c' * 32
        for owner in (marker, 'another-diagnostic'):
            responses = [subprocess.TimeoutExpired('docker', 10),
                         subprocess.CompletedProcess([], 0,
                            ('{"cloud.certcheck.owner":"' + owner + '"}').encode(), b'')]
            if owner == marker:
                responses.append(subprocess.CompletedProcess([], 0, b'', b''))
            with patch('certificate_live.uuid4', return_value=SimpleNamespace(hex=marker)), \
                    patch('certificate_live.subprocess.run', side_effect=responses) as run:
                result = check_live('minio', self.ca, 'b' * 64)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(any(command[1] == 'rm' for command in commands), owner == marker)
            self.assertEqual(result, 'TIMEOUT' if owner == marker else 'CLEANUP_UNCONFIRMED')
