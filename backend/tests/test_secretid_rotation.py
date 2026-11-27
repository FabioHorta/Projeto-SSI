"""Rehearse the real session against a synthetic issuer, with no live rotation.
These tests do not prove server conformance or deployed consumer reload."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from app.kms import KmsUnavailable
from app.kms_workloads import AppRoleSession

ROLES = {'runtime': ('cloud-kms-runtime', 3600), 'provisioner': ('cloud-kms-provisioner', 900)}


class SyntheticIssuer:
    def __init__(self):
        self.now = 0
        self.secret_ids = {}
        self.tokens = {}
        self.next_id = 0
        self.override_policy = None
        self.override_ttl = None

    def issue_secret(self, role):
        self.next_id += 1
        secret, accessor = f'synthetic-secret-{self.next_id}', f'synthetic-secret-accessor-{self.next_id}'
        self.secret_ids[accessor] = (role, secret, True)
        return {'role_id': 'synthetic-role-' + role, 'secret_id': secret,
                'secret_id_accessor': accessor, 'policy': ROLES[role][0], 'max_ttl': ROLES[role][1]}

    def request(self, method, path, payload):
        assert method == 'POST' and path == 'auth/kms-workloads/login'
        role = next((role for role in ROLES if payload['role_id'] == 'synthetic-role-' + role), None)
        if role is None or not any(r == role and secret == payload['secret_id'] and enabled
                                   for r, secret, enabled in self.secret_ids.values()):
            raise KmsUnavailable('Synthetic login rejected.')
        self.next_id += 1
        token, accessor = f'synthetic-token-{self.next_id}', f'synthetic-token-accessor-{self.next_id}'
        ttl = self.override_ttl if self.override_ttl is not None else ROLES[role][1]
        self.tokens[token] = {'accessor': accessor, 'until': self.now + ttl, 'valid': True}
        return 200, {'auth': {'client_token': token, 'accessor': accessor,
                    'policies': [self.override_policy or ROLES[role][0]], 'lease_duration': ttl}}

    def destroy_secret(self, role, accessor):
        found_role, secret, enabled = self.secret_ids[accessor]
        if found_role != role:
            raise ValueError('Synthetic role/accessor mismatch.')
        self.secret_ids[accessor] = (role, secret, False)

    def token_usable(self, token):
        record = self.tokens[token]
        return record['valid'] and self.now < record['until']

    def revoke_token_accessor(self, accessor):
        matching = [record for record in self.tokens.values() if record['accessor'] == accessor]
        if len(matching) != 1:
            raise ValueError('Synthetic token accessor not found.')
        matching[0]['valid'] = False


def session(issuer, profile):
    # Avoid any CA read/network initialization; every login is a synthetic call.
    with patch('app.kms.ssl.create_default_context', return_value=Mock()):
        result = AppRoleSession(endpoint='https://openbao.invalid:8200', ca_file=Path('/synthetic-ca.pem'),
            role_id=profile['role_id'], secret_id=profile['secret_id'], policy=profile['policy'],
            max_ttl=profile['max_ttl'], clock=lambda: issuer.now)
    result._json_request = issuer.request
    return result


class SecretIdRotationTests(unittest.TestCase):
    def test_both_roles_new_login_before_old_credential_revocation(self):
        for role in ROLES:
            with self.subTest(role=role):
                issuer = SyntheticIssuer()
                old = issuer.issue_secret(role)
                active = session(issuer, old)
                old_token = active.get_token()
                candidate = issuer.issue_secret(role)
                probe_token = session(issuer, candidate).get_token()
                self.assertTrue(issuer.token_usable(probe_token))
                issuer.revoke_token_accessor(issuer.tokens[probe_token]['accessor'])
                replacement = session(issuer, candidate)
                new_token = replacement.get_token()
                self.assertNotEqual(probe_token, new_token)
                self.assertFalse(issuer.token_usable(probe_token))
                self.assertTrue(issuer.token_usable(new_token))
                self.assertTrue(issuer.secret_ids[old['secret_id_accessor']][2])
                active = replacement  # Simulated consumer reload, not a deployed switch.
                self.assertEqual(active.get_token(), new_token)
                issuer.destroy_secret(role, old['secret_id_accessor'])
                with self.assertRaises(KmsUnavailable):
                    session(issuer, old).get_token()
                self.assertEqual(active.get_token(), new_token)
                self.assertTrue(issuer.token_usable(old_token))

    def test_changing_profile_or_invalidating_cache_does_not_replace_secret(self):
        issuer = SyntheticIssuer()
        old = issuer.issue_secret('runtime')
        old_session = session(issuer, old)
        bound_provider = old_session.get_token
        old_token = bound_provider()
        candidate = issuer.issue_secret('runtime')
        old.update(candidate)  # Models editing the input profile after construction.
        issuer.destroy_secret('runtime', next(key for key, value in issuer.secret_ids.items()
                                             if value[1] != candidate['secret_id']))
        self.assertEqual(bound_provider(), old_token)
        old_session.invalidate()
        with self.assertRaises(KmsUnavailable):
            bound_provider()  # Still tries the original SecretID.
        new_session = session(issuer, candidate)
        new_provider = new_session.get_token  # All old bound consumers need replacement.
        self.assertTrue(issuer.token_usable(new_provider()))

    def test_bad_candidate_does_not_justify_retiring_working_old_credential(self):
        for role in ROLES:
            for failure in ('policy', 'ttl'):
                with self.subTest(role=role, failure=failure):
                    issuer = SyntheticIssuer()
                    old = issuer.issue_secret(role)
                    active = session(issuer, old)
                    old_token = active.get_token()
                    candidate = issuer.issue_secret(role)
                    issuer.override_policy = 'root' if failure == 'policy' else None
                    issuer.override_ttl = ROLES[role][1] + 1 if failure == 'ttl' else None
                    with self.assertRaises(KmsUnavailable):
                        session(issuer, candidate).get_token()
                    self.assertTrue(issuer.secret_ids[old['secret_id_accessor']][2])
                    self.assertEqual(active.get_token(), old_token)
                    self.assertTrue(issuer.token_usable(old_token))
                    # A rejected auth response may still have issued a server token.
                    candidate_tokens = [value['accessor'] for key, value in issuer.tokens.items() if key != old_token]
                    issuer.destroy_secret(role, candidate['secret_id_accessor'])
                    for accessor in candidate_tokens:
                        issuer.revoke_token_accessor(accessor)

    def test_secret_revocation_and_token_revocation_are_separate_steps(self):
        issuer = SyntheticIssuer()
        profile = issuer.issue_secret('runtime')
        active = session(issuer, profile)
        token = active.get_token()
        issuer.destroy_secret('runtime', profile['secret_id_accessor'])
        self.assertTrue(issuer.token_usable(token))
        self.assertEqual(active.get_token(), token)
        with self.assertRaises(ValueError):
            issuer.revoke_token_accessor(profile['secret_id_accessor'])
        issuer.revoke_token_accessor(issuer.tokens[token]['accessor'])
        self.assertFalse(issuer.token_usable(token))
        active.invalidate()  # Forgetting locally does not itself revoke server tokens.
        with self.assertRaises(KmsUnavailable):
            active.get_token()

    def test_old_tokens_expire_under_their_own_lifetime(self):
        for role in ROLES:
            with self.subTest(role=role):
                issuer = SyntheticIssuer()
                profile = issuer.issue_secret(role)
                active = session(issuer, profile)
                token = active.get_token()
                issuer.destroy_secret(role, profile['secret_id_accessor'])
                issuer.now = ROLES[role][1]
                self.assertFalse(issuer.token_usable(token))
                with self.assertRaises(KmsUnavailable):
                    active.get_token()

    def test_runtime_accessor_cannot_be_destroyed_as_provisioner(self):
        issuer = SyntheticIssuer()
        profile = issuer.issue_secret('runtime')
        with self.assertRaises(ValueError):
            issuer.destroy_secret('provisioner', profile['secret_id_accessor'])
        self.assertTrue(issuer.secret_ids[profile['secret_id_accessor']][2])


if __name__ == '__main__':
    unittest.main()
