"""Public-certificate diagnostics; local-only unless --live is explicitly selected."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class CertificateReport:
    status: str
    problems: tuple[str, ...]
    server_from: datetime | None = None
    server_until: datetime | None = None
    ca_from: datetime | None = None
    ca_until: datetime | None = None
    days_remaining: int | None = None


def _read_certificate(path):
    """Read one size-bounded public PEM certificate; reject missing or multiple entries."""
    with Path(path).open('rb') as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Public certificate exceeds size limit.')
    certificates = x509.load_pem_x509_certificates(data)
    if len(certificates) != 1:
        raise ValueError('Exactly one certificate required.')
    return certificates[0]


def inspect_pair(server_path, ca_path, *, service, now=None, warn_days=None):
    """Check public validity, issuer and project identities, with an optional expiry warning."""
    if service not in {'minio', 'openbao'}:
        raise ValueError('Unknown project service.')
    if warn_days is not None and (type(warn_days) is not int or not 1 <= warn_days <= 3650):
        raise ValueError('Warning period must be 1 to 3650 days.')
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError('An aware UTC-compatible time is required.')
    now = now.astimezone(timezone.utc)
    try:
        server, ca = _read_certificate(server_path), _read_certificate(ca_path)
    except (OSError, ValueError, UnsupportedAlgorithm):
        return CertificateReport('FAIL', ('Required public certificate is missing, unreadable or invalid.',))
    problems = []
    for name, cert in (('Server', server), ('CA', ca)):
        if now < cert.not_valid_before_utc:
            problems.append(name + ' certificate is not valid yet.')
        if now >= cert.not_valid_after_utc:
            problems.append(name + ' certificate has expired.')
    try:
        ca.verify_directly_issued_by(ca)
        server.verify_directly_issued_by(ca)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        problems.append('Signature/issuer does not match the expected local CA.')
    try:
        ca_constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        server_constraints = server.extensions.get_extension_for_class(x509.BasicConstraints).value
        ca_usage = ca.extensions.get_extension_for_class(x509.KeyUsage).value
        purposes = server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if not ca_constraints.ca or ca_constraints.path_length != 0 or not ca_usage.key_cert_sign:
            problems.append('Local CA constraints do not match the project profile.')
        if server_constraints.ca or ExtendedKeyUsageOID.SERVER_AUTH not in purposes:
            problems.append('Server certificate purpose does not match the project profile.')
        sans = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (len(sans) != 3 or set(sans.get_values_for_type(x509.DNSName)) != {service, 'localhost'}
                or set(sans.get_values_for_type(x509.IPAddress)) != {ip_address('127.0.0.1')}):
            problems.append('Server identities do not match the expected project names/IP.')
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        problems.append('Required certificate extensions are missing or invalid.')
    until = min(server.not_valid_after_utc, ca.not_valid_after_utc)
    remaining = until - now
    status = 'FAIL' if problems else 'PASS'
    if not problems and warn_days is not None and remaining <= timedelta(days=warn_days):
        status = 'WARN'
    return CertificateReport(status, tuple(problems), server.not_valid_before_utc,
        server.not_valid_after_utc, ca.not_valid_before_utc, ca.not_valid_after_utc, remaining.days)


def warning_days(value):
    """Parse an explicit bounded warning window without choosing a default."""
    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError('Use a whole number of days.') from None
    if not 1 <= days <= 3650:
        raise argparse.ArgumentTypeError('Use 1 to 3650 days.')
    return days


def main():
    """Report selected local certificates and optionally run credential-free live TLS probes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--service', choices=['all', 'minio', 'openbao'], default='all')
    parser.add_argument('--warn-days', type=warning_days, default=None,
                        help='optional early-warning window; none is chosen by default')
    parser.add_argument('--live', action='store_true',
                        help='also check real TLS using temporary containers on the internal Docker networks')
    args = parser.parse_args()
    selected = ['minio', 'openbao'] if args.service == 'all' else [args.service]
    statuses = []
    for service in selected:
        directory = ROOT / 'secrets' / service / 'tls'
        server = directory / ('public.crt' if service == 'minio' else 'server.pem')
        report = inspect_pair(server, directory / 'ca.pem', service=service, warn_days=args.warn_days)
        statuses.append(report.status)
        print(f'{service}: {report.status}')
        if report.days_remaining is not None:
            print(f'  Server: {report.server_from.isoformat()} to {report.server_until.isoformat()}')
            print(f'  CA:     {report.ca_from.isoformat()} to {report.ca_until.isoformat()}')
            print(f'  Earliest expiry: {report.days_remaining} whole day(s) remaining (UTC).')
        for problem in report.problems:
            print('  ' + problem)
        if args.live:
            if report.status == 'FAIL':
                print('  Live TLS: SKIPPED because local certificate checks failed.')
            else:
                from certificate_live import check_live
                try:
                    expected = _read_certificate(server).fingerprint(hashes.SHA256()).hex()
                    live = check_live(service, directory / 'ca.pem', expected)
                except (OSError, ValueError, UnsupportedAlgorithm):
                    live = 'INPUT_FAILED'
                print('  Live TLS: ' + live)
                if live != 'PASS':
                    statuses.append('FAIL')
    if args.live:
        print('TLS only. No application request, token/private-key read or service restart. Temporary probes require confirmed cleanup.')
    else:
        print('Local files only. No live service, revocation status or private-key match was checked; nothing changed.')
    return 1 if 'FAIL' in statuses else 2 if 'WARN' in statuses else 0


if __name__ == '__main__':
    raise SystemExit(main())
