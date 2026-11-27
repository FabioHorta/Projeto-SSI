"""Verify the new workflow's permission, provenance and test isolation boundaries."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class WorkflowBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / '.github/workflows/code-quality.yml').read_text()
        self.workflow = yaml.load(self.text, Loader=yaml.BaseLoader)

    def test_pr_code_uses_unprivileged_events_and_permissions(self):
        self.assertEqual(set(self.workflow['on']), {'push', 'pull_request', 'workflow_dispatch'})
        self.assertEqual(self.workflow['permissions'], {'contents': 'read'})
        self.assertNotIn('pull_request_target', self.text)
        self.assertNotIn('secrets.', self.text)

    def test_actions_pinned_and_checkout_credentials_not_persisted(self):
        for job in self.workflow['jobs'].values():
            for step in job['steps']:
                if 'uses' in step:
                    self.assertRegex(step['uses'], r'^actions/[a-z-]+@[0-9a-f]{40}$')
                    if step['uses'].startswith('actions/checkout@'):
                        self.assertEqual(step['with']['persist-credentials'], 'false')

    def test_named_jobs_and_ephemeral_test_database(self):
        self.assertEqual(set(self.workflow['jobs']), {'quality', 'python-tests', 'secrets'})
        job = self.workflow['jobs']['python-tests']
        database = job['services']['postgres']['env']['POSTGRES_DB']
        self.assertTrue(database.endswith('_test'))
        self.assertTrue(job['env']['POSTGRES_DB'].endswith('_test'))
        self.assertIn('_test', job['env']['TEST_DATABASE_URL'])
        self.assertNotIn('docker compose', self.text)
        self.assertNotIn('.env.auth', self.text)

    def test_no_disabled_failure_steps_and_no_default_hook_replacement(self):
        self.assertNotIn('continue-on-error', self.text)
        self.assertNotIn('|| true', self.text)
        self.assertRegex(self.text, r'--redact')
        original = (ROOT / '.github/workflows/pr-declaration.yml').read_text()
        self.assertIn('pull_request_target:', original)
        self.assertNotIn('actions/checkout', original)


if __name__ == '__main__':
    unittest.main()
