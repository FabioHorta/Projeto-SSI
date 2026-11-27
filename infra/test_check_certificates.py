"""Public-certificate diagnostics with synthetic certificates; no real secrets."""
from datetime import datetime, timedelta, timezone
import importlib.util
from ipaddress import ip_address
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

spec = importlib.util.spec_from_file_location('certificate_check', Path(__file__).with_name('check-certificates.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
NOW = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)


def make_pair(root, *, service='minio', expires=30, starts=-1, ca_expires=90,
              identities=None, server_auth=True):
    ca_key, server_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic local CA')])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(NOW - timedelta(days=10)).not_valid_after(NOW + timedelta(days=ca_expires))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    sans = identities if identities is not None else [x509.DNSName(service), x509.DNSName('localhost'),
                                                    x509.IPAddress(ip_address('127.0.0.1'))]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, service)]))
            .issuer_name(name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW + timedelta(days=starts)).not_valid_after(NOW + timedelta(days=expires))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server_auth
                                                else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    server, authority = root / 'server.pem', root / 'ca.pem'
    server.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    authority.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return server, authority


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def inspect(self, **parameters):
        server, ca = make_pair(self.root, **parameters)
        return check.inspect_pair(server, ca, service=parameters.get('service', 'minio'), now=NOW)

    def test_valid_pair_is_read_only_and_has_no_implicit_warning_threshold(self):
        server, ca = make_pair(self.root, expires=1)
        before = server.read_bytes(), ca.read_bytes()
        result = check.inspect_pair(server, ca, service='minio', now=NOW)
        self.assertEqual(result.status, 'PASS')
        self.assertEqual(result.days_remaining, 1)
        self.assertEqual(before, (server.read_bytes(), ca.read_bytes()))

    def test_opt_in_warning_uses_earliest_chain_expiry(self):
        server, ca = make_pair(self.root, expires=30, ca_expires=3)
        result = check.inspect_pair(server, ca, service='minio', now=NOW, warn_days=5)
        self.assertEqual(result.status, 'WARN')
        self.assertEqual(result.days_remaining, 3)
        self.assertEqual(result.server_until, NOW + timedelta(days=30))
        self.assertEqual(result.ca_until, NOW + timedelta(days=3))

    def test_expired_future_and_exact_expiry_are_invalid(self):
        for values in ({'expires': -1, 'starts': -5}, {'starts': 1}, {'expires': 0}, {'ca_expires': -1}):
            with self.subTest(values=values):
                self.assertEqual(self.inspect(**values).status, 'FAIL')

    def test_wrong_missing_or_additional_identities_are_invalid(self):
        for identities in ([x509.DNSName('other')], [],
                           [x509.DNSName('minio'), x509.DNSName('localhost'),
                            x509.IPAddress(ip_address('127.0.0.1')), x509.DNSName('*.example')]):
            with self.subTest(identities=identities):
                self.assertEqual(self.inspect(identities=identities).status, 'FAIL')

    def test_openbao_expected_identity_and_server_purpose(self):
        self.assertEqual(self.inspect(service='openbao').status, 'PASS')
        self.assertEqual(self.inspect(server_auth=False).status, 'FAIL')

    def test_unrelated_ca_is_rejected_without_exposing_certificate_contents(self):
        server, ca = make_pair(self.root)
        other = self.root / 'other'
        other.mkdir()
        _, wrong_ca = make_pair(other)
        result = check.inspect_pair(server, wrong_ca, service='minio', now=NOW)
        self.assertEqual(result.status, 'FAIL')
        self.assertNotIn('BEGIN CERTIFICATE', str(result))

    def test_missing_invalid_oversized_and_multiple_certificates_fail_safely(self):
        server, ca = make_pair(self.root)
        original = server.read_bytes()
        for data in (b'not a certificate', b'x' * 65537, original + original):
            server.write_bytes(data)
            self.assertEqual(check.inspect_pair(server, ca, service='minio', now=NOW).status, 'FAIL')
        server.unlink()
        self.assertEqual(check.inspect_pair(server, ca, service='minio', now=NOW).status, 'FAIL')


if __name__ == '__main__':
    unittest.main()
