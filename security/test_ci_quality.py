"""Exercise quality-gate fixtures without services, credentials or Git commits."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ci_quality', ROOT / 'security/check_quality.py')
quality = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quality)


class QualityGateTests(unittest.TestCase):
    def test_python_syntax_and_empty_test_are_blocked(self):
        self.assertTrue(quality.inspect_python('backend/app/bad.py', 'def broken(:\n'))
        self.assertTrue(quality.inspect_python('backend/tests/test_empty.py', ''))
        self.assertTrue(quality.inspect_python('backend/tests/test_empty.py', '"""Only a header."""\n'))
        self.assertFalse(quality.inspect_python('backend/tests/test_ok.py', 'def test_ok():\n    assert True\n'))

    def test_regular_python_module_need_not_contain_tests(self):
        self.assertFalse(quality.inspect_python('backend/app/module.py', 'VALUE = 12\n'))

    def test_javascript_empty_tests_and_missing_suite_are_blocked(self):
        self.assertTrue(quality.inspect_javascript_test('frontend/crypto/tests/crypto.test.js', ''))
        self.assertTrue(quality.javascript_test_requirements(['frontend/main.js']))
        self.assertFalse(quality.javascript_test_requirements([
            'frontend/main.js', 'frontend/tests/main.test.js']))
        self.assertFalse(quality.javascript_test_requirements(['security/check-crypto-contract.mjs']))

    def test_missing_or_whitespace_javascript_tests_are_not_passes(self):
        self.assertTrue(quality.inspect_javascript_test('frontend/tests/main.test.js', '  \n'))
        self.assertFalse(quality.inspect_javascript_test('frontend/src/module.js', ''))

    def test_javascript_url_strings_do_not_hide_test_calls(self):
        self.assertFalse(quality.inspect_javascript_test(
            'frontend/tests/main.test.js', "const origin = 'https://testserver'; test('ok', () => {});"))
        self.assertTrue(quality.inspect_javascript_test(
            'frontend/tests/main.test.js', "const label = 'test(fake)'; // test('fake', () => {})"))

    def test_tracked_symlink_is_refused_before_source_read(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            outside = root / 'outside.py'
            outside.write_text('VALUE = 1\n')
            link = root / 'module.py'
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest('File symlink privilege is unavailable on this host.')
            self.assertTrue(quality.inspect_file(root, 'module.py'))


if __name__ == '__main__':
    unittest.main()
