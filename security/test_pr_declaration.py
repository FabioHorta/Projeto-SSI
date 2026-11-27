"""Test the exact trusted, inline validator used by GitHub Actions."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


class DeclarationTests(unittest.TestCase):
    def run_validator(self, body):
        workflow = yaml.safe_load((ROOT / '.github/workflows/pr-declaration.yml').read_text(encoding='utf-8'))
        script = workflow['jobs']['declaration']['steps'][0]['run']
        with tempfile.TemporaryDirectory() as folder:
            event = Path(folder) / 'event.json'
            event.write_text(json.dumps({'pull_request': {'body': body}}))
            env = dict(os.environ, GITHUB_EVENT_PATH=str(event))
            return subprocess.run([sys.executable, '-c', script], env=env,
                                  capture_output=True, text=True)

    def body(self):
        text = (ROOT / '.github/pull_request_template.md').read_text(encoding='utf-8')
        fields = {
            'PR author(s):': 'Matilde',
            'Direct AI use for this contribution: Yes / No': 'Direct AI use for this contribution: No',
            'Person(s) who interacted directly with AI (if any):': 'None',
            'AI outputs received from Fábio or Benedita: Yes / No': 'AI outputs received from Fábio or Benedita: No',
            'Description of received outputs (if any):': 'None',
            'Link to the relevant prompts/responses record in deliverable 5 (if applicable):': 'N/A',
            'Human review and corrections: describe what you checked, changed, accepted, or rejected and why.':
                'Human review and corrections: Checked access permissions and corrected error handling.',
        }
        for key, value in fields.items():
            if value in ('Matilde', 'None', 'N/A'):
                text = text.replace('- ' + key, '- ' + key + ' ' + value)
            else:
                text = text.replace(key, value)
        return text.replace('- [ ] I confirm', '- [x] I confirm')

    def test_complete_without_ai(self):
        result = self.run_validator(self.body())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_complete_windows_line_endings(self):
        result = self.run_validator(self.body().replace('\n', '\r\n'))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_windows_line_endings_do_not_relax_required_fields(self):
        body = self.body().replace('\n', '\r\n')
        for invalid in (body + '\r\n- PR author(s): Duplicate',
                        body.replace('contribution: No', 'contribution: Yes / No'),
                        body.replace('- [x] I confirm', '- [ ] I confirm')):
            with self.subTest(body=invalid):
                self.assertNotEqual(self.run_validator(invalid).returncode, 0)

    def test_blank_and_template_rejected(self):
        for body in (None, '', (ROOT / '.github/pull_request_template.md').read_text(encoding='utf-8')):
            self.assertNotEqual(self.run_validator(body).returncode, 0)

    def test_unchecked_rejected(self):
        self.assertNotEqual(self.run_validator(self.body().replace('[x]', '[ ]')).returncode, 0)

    def test_unauthorised_direct_user_rejected(self):
        body = self.body().replace('contribution: No', 'contribution: Yes').replace(
            'with AI (if any): None', 'with AI (if any): Matilde')
        self.assertNotEqual(self.run_validator(body).returncode, 0)

    def test_ai_requires_record(self):
        body = self.body().replace('contribution: No', 'contribution: Yes').replace(
            'with AI (if any): None', 'with AI (if any): Fábio')
        self.assertNotEqual(self.run_validator(body).returncode, 0)
        body = body.replace('(if applicable): N/A', '(if applicable): docs/deliverables/05-ai-usage/example.md')
        self.assertEqual(self.run_validator(body).returncode, 0)

    def test_received_outputs_require_description_and_record(self):
        body = self.body().replace('Benedita: No', 'Benedita: Yes')
        self.assertNotEqual(self.run_validator(body).returncode, 0)
        body = body.replace('outputs (if any): None', 'outputs (if any): API validation proposal from Fábio')
        body = body.replace('(if applicable): N/A', '(if applicable): docs/deliverables/05-ai-usage/example.md')
        self.assertEqual(self.run_validator(body).returncode, 0)

    def test_duplicate_fields_rejected(self):
        self.assertNotEqual(self.run_validator(self.body() + '\n- PR author(s): Chloe').returncode, 0)

    def test_empty_author_and_review_rejected(self):
        self.assertNotEqual(self.run_validator(self.body().replace('author(s): Matilde', 'author(s):')).returncode, 0)
        self.assertNotEqual(self.run_validator(self.body().replace(
            'Human review and corrections: Checked access permissions and corrected error handling.',
            'Human review and corrections:')).returncode, 0)

    def test_shell_text_is_not_executed(self):
        body = self.body().replace('author(s): Matilde', 'author(s): Matilde $(exit 99)')
        self.assertEqual(self.run_validator(body).returncode, 0)


if __name__ == '__main__':
    unittest.main()
