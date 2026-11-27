"""Exercise the real scanner in temporary staged repositories, without commits."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / '.gitleaks.toml'
SCANNER = os.environ.get('GITLEAKS_TEST_BINARY') or shutil.which('gitleaks')
DOCUMENT = 'docs/architecture/OWNER-ONLY-CONTRACT.md'


@unittest.skipUnless(SCANNER, 'Set GITLEAKS_TEST_BINARY to the installed scanner to run integration checks.')
class SecretExceptionTests(unittest.TestCase):
    def setUp(self):
        config = tomllib.loads(CONFIG.read_text(encoding='utf-8'))
        allow = config['rules'][0]['allowlists'][0]
        self.values = [pattern.removeprefix('^').removesuffix('$') for pattern in allow['regexes']]

    def scan(self, relative, content):
        """Scan staged synthetic content and return only status/rule identifiers."""
        with tempfile.TemporaryDirectory(prefix='ssi-scanner-test-') as folder:
            repo = Path(folder)
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
            for command in (['git', 'init', '-q'], ['git', 'add', '--', relative]):
                result = subprocess.run(command, cwd=repo, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, 'Temporary Git fixture setup failed.')
            report = repo / 'findings.json'
            result = subprocess.run([str(SCANNER), 'git', '--pre-commit', '--staged', '--redact',
                '--no-banner', '--log-level', 'error', '--config', str(CONFIG),
                '--report-format', 'json', '--report-path', str(report)], cwd=repo,
                capture_output=True, timeout=30)
            findings = json.loads(report.read_text()) if report.exists() else []
            return result.returncode, {finding['RuleID'] for finding in findings}

    def test_exact_public_fixture_values_are_allowed_in_the_document_only(self):
        content = '\n'.join('api_key = "' + value + '"' for value in self.values)
        code, rules = self.scan(DOCUMENT, content)
        self.assertEqual(code, 0, 'Reviewed exact public values should be accepted in the fixture document.')
        self.assertFalse(rules)

    def test_different_value_in_the_same_document_is_still_blocked(self):
        different = hashlib.sha256(b'synthetic-test-no-authentication-use').hexdigest()
        self.assertNotIn(different, self.values)
        code, rules = self.scan(DOCUMENT, 'api_key = "' + different + '"\n')
        self.assertEqual(code, 1, 'A different value must not inherit the fixture exception.')
        self.assertIn('generic-api-key', rules)

    def test_same_values_in_another_file_are_still_blocked(self):
        code, rules = self.scan('another-document.md', 'api_key = "' + self.values[-1] + '"\n')
        self.assertEqual(code, 1, 'The exact document path must also match.')
        self.assertIn('generic-api-key', rules)

    def test_other_default_rules_remain_enabled_inside_the_document(self):
        synthetic = 'gh' + 'p_' + 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2'
        code, rules = self.scan(DOCUMENT, 'github_token=' + synthetic + '\n')
        self.assertEqual(code, 1, 'Default provider-specific rules must remain enabled.')
        self.assertIn('github-pat', rules)


if __name__ == '__main__':
    unittest.main()
