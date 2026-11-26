"""Legacy tools must refuse TLS or unknown mode before any mutations."""
import subprocess
import unittest
from unittest.mock import patch

from storage_mode import require_http_development


class StorageModeTests(unittest.TestCase):
    def test_refuses_tls_and_unknown_modes(self):
        for code in (0, 1, 125):
            with patch('storage_mode.subprocess.run', return_value=subprocess.CompletedProcess([], code)):
                with self.assertRaises(RuntimeError):
                    require_http_development()

    def test_allows_only_absent_tls_marker(self):
        with patch('storage_mode.subprocess.run', return_value=subprocess.CompletedProcess([], 3)):
            require_http_development()


if __name__ == '__main__':
    unittest.main()
