"""Opt-in transition evidence: read-only inventory, TLS checks and unchanged mounts."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app.storage import create_storage

BASELINE = ROOT / '.tools/minio-tls-baseline.json'


def environment(path):
    """Read explicit test settings without changing application configuration or printing values."""
    values = {}
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip()
    return values


def docker(*args):
    """Run a bounded Docker inspection and withhold raw failure diagnostics."""
    result = subprocess.run(['docker', *args], cwd=ROOT, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError('Docker check failed; diagnostics withheld.')
    return result.stdout.decode()


def snapshot(values):
    """Fingerprint the restricted bucket inventory and record data-volume/service identities."""
    storage = create_storage(endpoint=values['MINIO_ENDPOINT'], access_key=values['MINIO_ACCESS_KEY'],
                             secret_key=values['MINIO_SECRET_KEY'], bucket=values['MINIO_BUCKET'],
                             ca_bundle=values.get('MINIO_CA_BUNDLE'))
    inventory = []
    for page in storage._client.get_paginator('list_objects_v2').paginate(Bucket=values['MINIO_BUCKET']):
        inventory.extend((item['Key'], item['Size'], item['ETag']) for item in page.get('Contents', []))
    fingerprint = hashlib.sha256(json.dumps(sorted(inventory)).encode()).hexdigest()
    ids = docker('ps', '-aq', '--filter', 'label=com.docker.compose.project=perdeu-se-na-cloud').split()
    inspected = json.loads(docker('inspect', *ids))
    services = {row['Config']['Labels']['com.docker.compose.service']: row['Id'] for row in inspected}
    minio = next(row for row in inspected if row['Config']['Labels']['com.docker.compose.service'] == 'minio')
    mount = next(row for row in minio['Mounts'] if row['Destination'] == '/data')
    if mount['Type'] != 'volume' or not mount.get('Name'):
        raise RuntimeError('Expected named data volume absent.')
    return {'volume': mount['Name'], 'inventory': fingerprint, 'object_count': len(inventory),
            'bucket': values['MINIO_BUCKET'], 'services': services}


def verify_https(values):
    """Verify real TLS trust/hostname rejection and refuse successful plaintext health access."""
    endpoint = values['MINIO_ENDPOINT']
    parts = urlsplit(endpoint)
    if parts.scheme != 'https' or parts.hostname != 'localhost':
        raise RuntimeError('Expected host TLS runtime environment.')
    context = ssl.create_default_context(cafile=values['MINIO_CA_BUNDLE'])
    url = endpoint + '/minio/health/live'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    with opener.open(url, timeout=5) as response:
        if response.status != 200:
            raise RuntimeError('HTTPS health check failed.')
    # An explicit unrelated trust store avoids ambient/system trust differences.
    unrelated = ssl.create_default_context(cafile=str(ROOT / 'secrets/openbao/tls/ca.pem'))
    with socket.create_connection(('127.0.0.1', parts.port), timeout=5) as connection:
        try:
            unrelated.wrap_socket(connection, server_hostname='localhost')
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise RuntimeError('Untrusted CA unexpectedly accepted.')
    with socket.create_connection(('127.0.0.1', parts.port), timeout=5) as connection:
        try:
            context.wrap_socket(connection, server_hostname='wrong.example')
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise RuntimeError('Wrong server identity unexpectedly accepted.')
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                'http://localhost:' + str(parts.port) + '/minio/health/live', timeout=5) as response:
            if response.status == 200:
                raise RuntimeError('Plain HTTP unexpectedly accepted.')
    except (urllib.error.URLError, ConnectionError):
        pass
    print('PASS: actual MinIO HTTPS; unrelated CA and wrong hostname rejected; HTTP health not accepted.')


def main():
    """Record or compare transition evidence; never migrate data or replace services."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['baseline', 'verify'])
    args = parser.parse_args()
    if args.action == 'baseline':
        data = snapshot(environment(ROOT / '.env.backend'))
        BASELINE.parent.mkdir(exist_ok=True)
        with BASELINE.open('x', encoding='utf-8') as stream:
            json.dump(data, stream)
        print('PASS: pre-TLS object inventory fingerprint and data volume recorded; no data changed.')
    else:
        values = environment(ROOT / 'secrets/minio/runtime/.env.backend.tls')
        verify_https(values)
        current, old = snapshot(values), json.loads(BASELINE.read_text())
        if any(current[key] != old[key] for key in ('volume', 'inventory', 'object_count', 'bucket')):
            raise RuntimeError('Pre/post storage inventory or volume mismatch.')
        if any(current['services'].get(name) != identifier for name, identifier in old['services'].items() if name != 'minio'):
            raise RuntimeError('An unrelated service was replaced.')
        print('PASS: unchanged named data volume and existing object inventory; other service containers unchanged.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: TLS transition check (' + type(error).__name__ + '); sensitive diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
