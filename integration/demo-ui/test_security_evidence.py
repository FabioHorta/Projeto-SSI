"""Offline evidence checks must distinguish absence from unavailable services."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError, EndpointConnectionError

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    with patch.object(Path, 'read_text', side_effect=AssertionError('Import must not read secrets')), \
         patch.object(Path, 'exists', return_value=False):
        spec.loader.exec_module(module)
    return module


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = load(ROOT / 'integration/demo-ui/security_evidence.py', 'evidence_test')

    def test_only_explicit_missing_object_is_absence(self):
        for code in ('404', 'NoSuchKey', 'NotFound'):
            client = Mock()
            client.head_object.side_effect = ClientError({'Error': {'Code': code}}, 'HeadObject')
            self.assertTrue(self.evidence.object_missing(client, 'synthetic', 'opaque'))
        self.assertFalse(self.evidence.object_missing(Mock(), 'synthetic', 'opaque'))

    def test_authorization_and_connection_errors_are_not_absence(self):
        for error in (ClientError({'Error': {'Code': 'AccessDenied'}}, 'HeadObject'),
                      EndpointConnectionError(endpoint_url='https://unavailable.invalid')):
            client = Mock()
            client.head_object.side_effect = error
            with self.assertRaises(type(error)):
                self.evidence.object_missing(client, 'synthetic', 'opaque')

    def test_deletion_conclusion_requires_all_three_observations(self):
        self.evidence.require_deleted('DELETED', 'DELETED', 404, True)
        self.evidence.require_deleted('TOMBSTONED', 'DELETED', 404, True)
        for values in (('ACTIVE', 'DELETED', 404, True), ('DELETED', 'DELETED', 200, True),
                       ('DELETED', 'DELETED', 404, False), ('TOMBSTONED', 'KE_DESTRUCTION_PENDING', 404, True)):
            with self.assertRaises(RuntimeError):
                self.evidence.require_deleted(*values)


class TeardownTests(unittest.TestCase):
    def test_failed_teardown_preserves_credentials(self):
        demo = load(ROOT / 'infra/file-demo.py', 'file_demo_test')
        with patch.object(demo, 'run', side_effect=SystemExit('compose failed')) as run, \
             patch.object(demo.shutil, 'rmtree') as remove, \
             patch.object(Path, 'exists', return_value=False), \
             patch('sys.argv', ['file-demo.py', 'destroy', '--yes']):
            with self.assertRaises(SystemExit):
                demo.main()
            self.assertNotEqual(run.call_args.kwargs.get('check'), False,
                                'Teardown must enforce command success before deleting credentials.')
            remove.assert_not_called()


if __name__ == '__main__':
    unittest.main()

