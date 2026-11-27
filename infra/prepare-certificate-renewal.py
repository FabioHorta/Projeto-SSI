"""Generate/revalidate isolated TLS candidates; never activate or replace files."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'secrets/certificate-candidates'


def load_tool(filename, name):
    """Import a fixed local helper without invoking its service-changing entry point."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MINIO = load_tool('minio-tls.py', '_renewal_minio')
OPENBAO = load_tool('openbao.py', '_renewal_openbao')
CHECK = load_tool('check-certificates.py', '_renewal_public_check')


def candidate_path(service, base, identifier):
    """Confine a valid candidate identity to its staging path and reject link redirects."""
    if service not in {'minio', 'openbao'} or not isinstance(identifier, str) or not re.fullmatch(r'[0-9a-f]{32}', identifier):
        raise ValueError('Invalid service or candidate identity.')
    base = Path(base).resolve()
    path = base / service / identifier
    if path.resolve() != path:
        raise ValueError('Candidate junctions/symlinks are not accepted.')
    return path


def read_bounded(path, limit=65536):
    """Read bounded staged material after refusing stable path redirects."""
    if path.resolve() != path.absolute():
        raise ValueError('Staged file junctions/symlinks are not accepted.')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Staged input exceeds its bound.')
    return data


def material_manifest(service, path):
    """Validate staged certificates/keypairs and derive the prepared-only public manifest."""
    server_file = path / 'tls' / ('public.crt' if service == 'minio' else 'server.pem')
    ca_file = path / 'tls/ca.pem'
    key_file = path / 'tls' / ('private.key' if service == 'minio' else 'server.key')
    for item in (server_file, ca_file, key_file, path / 'operator/ca.key'):
        if item.resolve() != item.absolute():
            raise ValueError('Staged file junctions/symlinks are not accepted.')
    report = CHECK.inspect_pair(server_file, ca_file, service=service)
    if report.status != 'PASS':
        raise ValueError('Staged public certificate validation failed.')
    server, ca = CHECK._read_certificate(server_file), CHECK._read_certificate(ca_file)
    if server.not_valid_after_utc > ca.not_valid_after_utc:
        raise ValueError('Server certificate outlives its CA.')
    for certificate, key_path in ((server, key_file), (ca, path / 'operator/ca.key')):
        key = serialization.load_pem_private_key(read_bounded(key_path), password=None)
        if (not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 3072
                or certificate.signature_hash_algorithm.name != 'sha256'
                or key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                   != certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
            raise ValueError('Staged private key/certificate or algorithm mismatch.')
    return {'format_version': 1, 'service': service, 'candidate_id': path.name,
            'state': 'prepared-not-active',
            'server_certificate_sha256': server.fingerprint(hashes.SHA256()).hex(),
            'ca_certificate_sha256': ca.fingerprint(hashes.SHA256()).hex(),
            'server_valid_until': server.not_valid_after_utc.isoformat(),
            'ca_valid_until': ca.not_valid_after_utc.isoformat()}


def prepare(service, base=BASE, *, candidate_id=None):
    """Generate a fresh protected candidate, validate it and write its exclusive manifest."""
    path = candidate_path(service, base, candidate_id if candidate_id is not None else uuid4().hex)
    if path.exists():
        raise FileExistsError('Existing candidate preserved.')
    MINIO.protect_directory(path.parent.parent)
    MINIO.protect_directory(path.parent)
    (MINIO if service == 'minio' else OPENBAO).create_tls(path)
    manifest = material_manifest(service, path)
    MINIO.write_exclusive(path / 'PREPARED.json', (json.dumps(manifest, indent=2) + '\n').encode())
    return path


def unique_fields(pairs):
    """Reject duplicate prepared-manifest fields."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate manifest field.')
        result[key] = value
    return result


def validate(service, base, identifier):
    """Recheck staged material against its recorded service, identity and public fingerprints."""
    path = candidate_path(service, base, identifier)
    manifest = json.loads(read_bounded(path / 'PREPARED.json', limit=8192), object_pairs_hook=unique_fields)
    if (not isinstance(manifest, dict) or type(manifest.get('format_version')) is not int
            or manifest != material_manifest(service, path)):
        raise ValueError('Candidate manifest does not match staged material.')
    return manifest


def main():
    """Prepare or revalidate candidates inside the fixed staging tree; never activate them."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'validate'])
    parser.add_argument('--service', choices=['all', 'minio', 'openbao'], default='all')
    parser.add_argument('--candidate', help='32-character candidate identity, required for validation')
    args = parser.parse_args()
    if args.action == 'validate' and (args.service == 'all' or args.candidate is None):
        parser.error('Validation requires one --service and its --candidate identity.')
    if args.action == 'prepare' and args.candidate is not None:
        parser.error('Prepare chooses a fresh random identity; --candidate is for validation only.')
    # CLI staging cannot be redirected outside the intended ignored secrets tree.
    if BASE.resolve() != ROOT.resolve() / 'secrets/certificate-candidates':
        raise ValueError('Staging location is outside the intended secrets tree.')
    services = ['minio', 'openbao'] if args.service == 'all' else [args.service]
    for service in services:
        if args.action == 'prepare':
            path = prepare(service)
            print(f'PASS: prepared {service} candidate {path.name}; not activated.')
        else:
            validate(service, BASE, args.candidate)
            print(f'PASS: {service} candidate validated; not activated.')
    print('Active certificates, trust configuration and services were not changed. Validity starts at generation.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: candidate preparation/validation (' + type(error).__name__ +
              '); existing/partial material preserved; sensitive diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
