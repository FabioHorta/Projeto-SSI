"""Certificate and actual HTTPS verification tests; no Docker or real secrets."""
import http.server
import importlib.util
from ipaddress import ip_address
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import serialization

spec = importlib.util.spec_from_file_location('minio_tls', Path(__file__).with_name('minio-tls.py'))
tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'tls test')

    def log_message(self, *args):
        pass


class MinioTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name) / 'minio'
        tls.create_tls(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_certificate_constraints_identities_and_key_separation(self):
        cert = x509.load_pem_x509_certificate((self.root / 'tls/public.crt').read_bytes())
        ca = x509.load_pem_x509_certificate((self.root / 'tls/ca.pem').read_bytes())
        cert.verify_directly_issued_by(ca)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(san.get_values_for_type(x509.DNSName), ['minio', 'localhost'])
        self.assertEqual(san.get_values_for_type(x509.IPAddress), [ip_address('127.0.0.1')])
        self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length, 0)
        self.assertEqual(cert.public_key().key_size, 3072)
        self.assertEqual(cert.signature_hash_algorithm.name, 'sha256')
        self.assertLessEqual((cert.not_valid_after_utc - cert.not_valid_before_utc).days, 90)
        server = serialization.load_pem_private_key((self.root / 'tls/private.key').read_bytes(), None)
        signing = serialization.load_pem_private_key((self.root / 'operator/ca.key').read_bytes(), None)
        self.assertNotEqual(server.public_key().public_numbers(), signing.public_key().public_numbers())
        self.assertFalse((self.root / 'tls/ca.key').exists())

    def test_prepare_refuses_existing_target_without_changing_material(self):
        original = (self.root / 'tls/private.key').read_bytes()
        with self.assertRaises(FileExistsError):
            tls.create_tls(self.root)
        self.assertEqual(original, (self.root / 'tls/private.key').read_bytes())

    def test_real_https_trust_and_hostname_checks(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), QuietHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / 'tls/public.crt', self.root / 'tls/private.key')
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_port
            context = ssl.create_default_context(cafile=str(self.root / 'tls/ca.pem'))
            with urllib.request.urlopen(f'https://localhost:{port}', context=context, timeout=3) as response:
                self.assertEqual(response.read(), b'tls test')
            with self.assertRaises(urllib.error.URLError):
                urllib.request.urlopen(f'https://localhost:{port}', timeout=3)
            import socket
            with socket.create_connection(('127.0.0.1', port), timeout=3) as connection:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    context.wrap_socket(connection, server_hostname='wrong.example')
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_tls_environment_is_separate_and_exclusive(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / '.env.backend'
            source.write_text('MINIO_ENDPOINT=http://localhost:9000\nMINIO_SECRET_KEY=synthetic\n')
            target = Path(folder) / 'runtime/.env.backend.tls'
            tls.create_runtime_environment(source, target, self.root / 'tls/ca.pem', 12345)
            content = target.read_text()
            self.assertIn('MINIO_ENDPOINT=https://localhost:12345', content)
            self.assertIn('MINIO_CA_BUNDLE=', content)
            self.assertIn('MINIO_SECRET_KEY=synthetic', content)
            self.assertIn('http://localhost:9000', source.read_text())
            with self.assertRaises(FileExistsError):
                tls.create_runtime_environment(source, target, self.root / 'tls/ca.pem', 12345)


if __name__ == '__main__':
    unittest.main()
