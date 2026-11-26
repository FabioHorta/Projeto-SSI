"""Offline checks for temporary public content and credential-safe logs."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('ngrok_demo', Path(__file__).with_name('ngrok-demo.py'))
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class DemoTests(unittest.TestCase):
    def test_public_directory_contains_only_the_synthetic_index(self):
        directory = demo.public_directory()
        try:
            self.assertEqual([path.name for path in directory.iterdir()], ['index.html'])
            self.assertEqual((directory / 'index.html').read_bytes(), demo.CONTENT)
            self.assertNotEqual(directory.parent, demo.ROOT)
        finally:
            (directory / 'index.html').unlink()
            directory.rmdir()

    def test_redaction_removes_secret_without_changing_public_url(self):
        token = 'synthetic-secret-token'
        value = demo.redact('authtoken='+token+' https://example.ngrok-free.dev', token)
        self.assertNotIn(token, value)
        self.assertIn('https://example.ngrok-free.dev', value)


if __name__ == '__main__':
    unittest.main()
