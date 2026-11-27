"""Offline workload credential lifecycle and provisioning tests."""
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from app.kms import KmsUnavailable
from app.kms_workloads import AppRoleSession, KeyDestroyer, KeyProvisioner


class WorkloadTests(unittest.TestCase):
    def session(self, clock):
        with patch('app.kms.ssl.create_default_context', return_value=Mock()):
            return AppRoleSession(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
                                  role_id='synthetic-role', secret_id='synthetic-secret',
                                  policy='cloud-kms-runtime', max_ttl=3600, clock=clock)

    def test_token_is_cached_then_refreshed_before_expiry(self):
        now = [0]
        session = self.session(lambda: now[0])
        def reply(token):
            return (200, {'auth': {'client_token': token,
                                  'policies': ['cloud-kms-runtime'], 'lease_duration': 3600}})
        session._json_request = Mock(side_effect=[reply('synthetic-first'), reply('synthetic-second')])
        self.assertEqual(session.get_token(), 'synthetic-first')
        now[0] = 3500
        self.assertEqual(session.get_token(), 'synthetic-first')
        now[0] = 3571
        self.assertEqual(session.get_token(), 'synthetic-second')
        self.assertEqual(session._json_request.call_count, 2)

    def test_default_policy_or_wrong_ttl_fail_closed(self):
        for policies, ttl in [(['cloud-kms-runtime', 'default'], 60), (['root'], 60),
                              (['cloud-kms-runtime'], 7200), (['cloud-kms-runtime'], 0)]:
            session = self.session(lambda: 0)
            session._json_request = Mock(return_value=(200, {'auth': {'client_token': 'synthetic-token',
                                             'policies': policies, 'lease_duration': ttl}}))
            with self.assertRaises(KmsUnavailable):
                session.get_token()

    def test_concurrent_requests_share_one_login(self):
        session = self.session(lambda: 0)
        session._json_request = Mock(return_value=(200, {'auth': {'client_token': 'synthetic-token',
                            'policies': ['cloud-kms-runtime'], 'lease_duration': 3600}}))
        results = []
        threads = [threading.Thread(target=lambda: results.append(session.get_token())) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, ['synthetic-token'] * 8)
        session._json_request.assert_called_once()

    def test_provisioner_rejects_existing_exportable_keys(self):
        with patch('app.kms.ssl.create_default_context', return_value=Mock()):
            provisioner = KeyProvisioner(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
                                         token_provider=lambda: 'synthetic-provisioner')
        provisioner._json_request = Mock(return_value=(200, {'data': {'type': 'aes256-gcm96',
                      'exportable': True, 'allow_plaintext_backup': False, 'deletion_allowed': False}}))
        with self.assertRaises(KmsUnavailable):
            provisioner.ensure_key(uuid4())
        provisioner._json_request.assert_called_once()

    def test_provisioner_creates_and_verifies_a_new_key(self):
        with patch('app.kms.ssl.create_default_context', return_value=Mock()):
            provisioner = KeyProvisioner(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
                                         token_provider=lambda: 'synthetic-provisioner')
        safe = {'type': 'aes256-gcm96', 'exportable': False, 'allow_plaintext_backup': False,
                'deletion_allowed': True}
        provisioner._json_request = Mock(side_effect=[(404, {}), (204, {}), (204, {}), (200, {'data': safe})])
        provisioner.ensure_key(uuid4())
        operations = [call.args[0] for call in provisioner._json_request.call_args_list]
        self.assertEqual(operations, ['GET', 'POST', 'POST', 'GET'])


if __name__ == '__main__':
    unittest.main()


class FakeTransitKeys:
    """Stateful Transit key store at the request level: GET/DELETE on transit/keys/<name>."""

    def __init__(self, existing=(), ignore_delete=False):
        self.keys, self.ignore_delete, self.calls = set(existing), ignore_delete, []

    def __call__(self, method, path, payload=None, token=None, expected=(200,)):
        self.calls.append(method)
        name = path.rsplit('/', 1)[1]
        if method == 'GET':
            status = 200 if name in self.keys else 404
        elif method == 'DELETE':
            if not self.ignore_delete:
                self.keys.discard(name)
            status = 204
        else:
            raise AssertionError('unexpected method')
        if status not in expected:
            raise KmsUnavailable('unexpected status')
        return status, {}


class KeyDestroyerTests(unittest.TestCase):
    def destroyer(self, transit, token_provider=lambda: 'synthetic-deleter'):
        with patch('app.kms.ssl.create_default_context', return_value=Mock()):
            destroyer = KeyDestroyer(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
                                     token_provider=token_provider)
        destroyer._json_request = transit
        return destroyer

    def test_existing_key_is_deleted_and_absence_confirmed(self):
        file_id = uuid4()
        transit = FakeTransitKeys({'file-' + str(file_id), 'file-other'})
        self.destroyer(transit).destroy(file_id)
        self.assertEqual(transit.keys, {'file-other'})

    def test_already_absent_key_is_confirmed_without_delete(self):
        transit = FakeTransitKeys()
        self.destroyer(transit).destroy(uuid4())
        self.assertNotIn('DELETE', transit.calls)

    def test_key_still_present_after_delete_is_unconfirmed(self):
        file_id = uuid4()
        with self.assertRaises(KmsUnavailable):
            self.destroyer(FakeTransitKeys({'file-' + str(file_id)}, ignore_delete=True)).destroy(file_id)

    def test_missing_credential_or_non_uuid_name_never_reaches_kms(self):
        def broken():
            raise RuntimeError('no credential')
        transit = FakeTransitKeys()
        with self.assertRaises(KmsUnavailable):
            self.destroyer(transit, broken).destroy(uuid4())
        with self.assertRaises(ValueError):
            self.destroyer(transit).destroy('file-*')
        self.assertEqual(transit.calls, [])
