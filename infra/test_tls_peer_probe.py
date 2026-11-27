"""Real synthetic TLS handshakes; private keys exist only in test fixtures."""
from datetime import datetime, timedelta, timezone
import hashlib
from ipaddress import ip_address
import http.server
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tls_peer_probe import probe


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


def certificates(root, name='localhost'):
    key, ca_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic CA')])
    ca = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(ca_key, hashes.SHA256()))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    server = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
              .not_valid_after(now + timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)] +
                  ([x509.IPAddress(ip_address('127.0.0.1'))] if name == 'localhost' else [])), False)
              .sign(ca_key, hashes.SHA256()))
    for filename, certificate in [('ca.pem', ca), ('server.pem', server)]:
        (root / filename).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (root / 'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return hashlib.sha256(server.public_bytes(serialization.Encoding.DER)).hexdigest()


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def start_server(self, name='localhost'):
        digest = certificates(self.root, name)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), QuietHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / 'server.pem', self.root / 'key.pem')
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(2)))
        return server.server_port, digest

    def test_valid_peer_matches_local_der_fingerprint(self):
        port, digest = self.start_server()
        self.assertEqual(probe('127.0.0.1', port, self.root / 'ca.pem', digest, timeout=2), 'PASS')

    def test_trusted_different_certificate_is_not_accepted_as_local_match(self):
        port, digest = self.start_server()
        self.assertEqual(probe('127.0.0.1', port, self.root / 'ca.pem', '0' * 64, timeout=2), 'CERTIFICATE_MISMATCH')

    def test_wrong_hostname_fails(self):
        port, digest = self.start_server('wrong.example')
        self.assertEqual(probe('127.0.0.1', port, self.root / 'ca.pem', digest, timeout=2), 'TLS_FAILED')

    def test_unrelated_ca_fails_with_otherwise_correct_hostname(self):
        port, digest = self.start_server()
        other = self.root / 'other'
        other.mkdir()
        certificates(other)
        self.assertEqual(probe('127.0.0.1', port, other / 'ca.pem', digest, timeout=2), 'TLS_FAILED')

    def test_handshake_timeout_is_bounded(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        self.addCleanup(listener.close)
        connections = []
        thread = threading.Thread(target=lambda: connections.append(listener.accept()[0]), daemon=True)
        thread.start()
        certificates(self.root)
        try:
            self.assertEqual(probe('127.0.0.1', listener.getsockname()[1], self.root / 'ca.pem', '0' * 64,
                                   timeout=0.1), 'TIMEOUT')
        finally:
            thread.join(1)
            for connection in connections:
                connection.close()

    def test_unreachable_peer_is_not_success(self):
        certificates(self.root)
        with socket.socket() as available:
            available.bind(('127.0.0.1', 0))
            port = available.getsockname()[1]
        self.assertIn(probe('127.0.0.1', port, self.root / 'ca.pem', '0' * 64, timeout=1),
                      {'CONNECTION_FAILED', 'TIMEOUT'})
