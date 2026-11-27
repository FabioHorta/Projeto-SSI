"""Offline checks for deployment ACLs and credential lifetime boundaries."""
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('workloads', Path(__file__).with_name('kms-workloads.py'))
workloads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workloads)


class PolicyTests(unittest.TestCase):
    def test_runtime_cannot_create_configure_or_delete(self):
        paths = json.loads(workloads.policy('runtime'))['path']
        self.assertEqual(paths['transit/encrypt/file-*']['capabilities'], ['update'])
        self.assertFalse(any('/keys/' in path for path in paths))
        self.assertFalse(any('create' in rule['capabilities'] or 'delete' in rule['capabilities']
                             for rule in paths.values()))

    def test_provisioner_cannot_encrypt_or_export_and_only_enables_deletion(self):
        paths = json.loads(workloads.policy('provisioner'))['path']
        self.assertFalse(any('/encrypt/' in path or '/decrypt/' in path for path in paths))
        self.assertEqual(paths['transit/keys/+']['allowed_parameters']['exportable'], [False])
        self.assertEqual(paths['transit/keys/+/config']['allowed_parameters'], {'deletion_allowed': [True]})
        self.assertEqual(paths['transit/export/*']['capabilities'], ['deny'])

    def test_creation_cannot_swallow_config_or_rotation_subpaths(self):
        paths = json.loads(workloads.policy('provisioner'))['path']
        self.assertNotIn('transit/keys/file-*', paths)
        self.assertIn('transit/keys/+', paths)
        self.assertEqual(paths['transit/keys/+/rotate']['capabilities'], ['deny'])

    def test_deleter_can_only_read_and_delete_file_keys(self):
        paths = json.loads(workloads.policy('deleter'))['path']
        self.assertEqual(sorted(paths['transit/keys/+']['capabilities']), ['delete', 'read'])
        granted = {cap for rule in paths.values() for cap in rule['capabilities']} - {'deny'}
        self.assertEqual(granted, {'read', 'delete', 'update'})  # update only for token self-revoke
        self.assertEqual(paths['auth/token/revoke-self']['capabilities'], ['update'])
        for denied in ('transit/keys/+/config', 'transit/keys/+/rotate', 'transit/encrypt/*',
                       'transit/decrypt/*', 'transit/export/*', 'transit/backup/*'):
            self.assertEqual(paths[denied]['capabilities'], ['deny'], denied)

    def test_token_maximums_and_no_default_policy(self):
        for role, ttl in [('runtime', 3600), ('provisioner', 900), ('deleter', 900)]:
            config = workloads.role_config(role)
            self.assertEqual(config['token_explicit_max_ttl'], ttl)
            self.assertTrue(config['token_no_default_policy'])


if __name__ == '__main__':
    unittest.main()
