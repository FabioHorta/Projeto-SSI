"""Local OpenBao operator tooling. Never print tokens, shares or API diagnostics."""
import argparse
import base64
import getpass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import warnings
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
SECRETS = ROOT / 'secrets/openbao'
OPERATOR = SECRETS / 'operator'
ADDRESS = 'https://openbao:8200'
CLIENT_IMAGE = 'curlimages/curl@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93'


def protect_directory(path):
    """Apply operator ACLs or Unix owner permissions to the local material directory."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == 'nt':
        identity = subprocess.check_output(['whoami'], text=True).strip()
        result = subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r',
                                 identity + ':(OI)(CI)F'], capture_output=True)
        if result.returncode:
            raise RuntimeError('Unable to restrict local directory ACLs.')
    else:
        path.chmod(0o700)


def write_secret(path, content):
    """Create and flush one new protected file without replacing existing material."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def create_tls(target):
    """Generate the approved independent OpenBao CA/server keys and public certificates."""
    if target.exists():
        raise FileExistsError('Existing OpenBao material preserved; review before changing it.')
    protect_directory(target)
    tls, operator = target / 'tls', target / 'operator'
    tls.mkdir(mode=0o700)
    operator.mkdir(mode=0o700)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.now(timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Project local OpenBao CA')])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'openbao')]))
            .issuer_name(ca.subject).public_key(server_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('openbao'), x509.DNSName('localhost'),
                                                      x509.IPAddress(ip_address('127.0.0.1'))]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
            .sign(ca_key, hashes.SHA256()))
    for path, key in [(operator / 'ca.key', ca_key), (tls / 'server.key', server_key)]:
        write_secret(path, key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write_secret(tls / 'ca.pem', ca.public_bytes(serialization.Encoding.PEM))
    write_secret(tls / 'server.pem', cert.public_bytes(serialization.Encoding.PEM))


def key_name(name):
    """Require a canonical file-UUID key name before building privileged Transit paths."""
    if not re.fullmatch(r'file-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', name):
        raise ValueError('Canonical file key name required.')
    return name


def runtime_policy(name):
    """Limit a synthetic runtime identity to wrapping operations on one exact file key."""
    name = key_name(name)
    return '\n'.join(f'path "transit/{action}/{name}" {{ capabilities = ["update"] }}'
                     for action in ['encrypt', 'decrypt'])


def deletion_policy(name):
    """Limit synthetic deletion authority to one validated exact file key."""
    return f'path "transit/keys/{key_name(name)}" {{ capabilities = ["delete"] }}'


def curl_configuration(method, path, payload, token):
    """Build a controlled internal HTTPS request; send sensitive headers/body through stdin."""
    if method not in {'GET', 'POST', 'PUT', 'DELETE'} or not re.fullmatch(r'[A-Za-z0-9/_-]+', path):
        raise ValueError('Invalid internal API operation.')
    fields = [('url', ADDRESS + '/v1/' + path), ('request', method),
              ('header', 'Content-Type: application/json')]
    if token:
        fields.append(('header', 'X-Vault-Token: ' + token))
    if payload is not None:
        fields.append(('data-binary', json.dumps(payload)))
    return '\n'.join(key + ' = ' + json.dumps(value) for key, value in fields) + '\n'


class Api:
    def call(self, method, path, payload=None, token=None, expected=(200, 204)):
        # Client receives only the public CA mount. Tokens/shares use binary stdin,
        # avoiding host argument/env disclosure and Windows CRLF translation.
        """Execute a bounded CA-verified internal request and return only expected statuses."""
        args = ['docker', 'run', '--rm', '-i', '--read-only', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges', '--pids-limit', '32', '--memory', '64m',
                '--network', 'perdeu-se-na-cloud_kms', '--mount',
                f'type=bind,source={(SECRETS / "tls/ca.pem").resolve()},target=/ca.pem,readonly',
                CLIENT_IMAGE, '--disable', '--config', '-', '--cacert', '/ca.pem',
                '--proto', '=https', '--noproxy', '*', '--silent', '--show-error',
                '--connect-timeout', '5', '--max-time', '15', '--max-filesize', '1048576',
                '--write-out', '\n%{http_code}']
        result = subprocess.run(args, input=curl_configuration(method, path, payload, token).encode(),
                                capture_output=True, cwd=ROOT, timeout=60)
        if result.returncode:
            raise RuntimeError('Internal HTTPS client failed; diagnostics withheld.')
        data, separator, status_bytes = result.stdout.rpartition(b'\n')
        if not separator or not status_bytes.isdigit():
            raise RuntimeError('Invalid internal HTTPS response.')
        status = int(status_bytes)
        if status not in expected:
            raise RuntimeError(f'OpenBao request rejected (HTTP {status}); diagnostics withheld.')
        return status, json.loads(data) if data else {}


def root_token():
    """Read the historical bootstrap credential; unavailable after its authorized retirement."""
    return (OPERATOR / 'bootstrap-root.token').read_text().strip()


def initialize(api):
    """Perform the one-time approved initialization and retain protected shares/operator material."""
    _, state = api.call('GET', 'sys/init')
    if state['initialized']:
        raise RuntimeError('Already initialized; do not reset volumes or overwrite shares.')
    # Reserve an exclusive recovery output before the irreversible request.
    recovery = OPERATOR / 'initialization.json'
    descriptor = os.open(recovery, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        _, result = api.call('POST', 'sys/init', {'secret_shares': 3, 'secret_threshold': 2})
        stream.write(json.dumps(result).encode())
        stream.flush()
        os.fsync(stream.fileno())
    for index, share in enumerate(result['keys_base64'], 1):
        write_secret(OPERATOR / f'unseal-{index}.share', share.encode())
    write_secret(OPERATOR / 'bootstrap-root.token', result['root_token'].encode())
    recovery.unlink()  # Separate verified files now contain the material.
    print('PASS: initialized 3 shares, threshold 2; separate protected local files created, values not displayed')
    print('CUSTODY PENDING: all shares are initially local; distribute to agreed custodians outside Git.')


def unseal_local(api):
    """Demonstrate threshold unseal using local shares only when explicitly selected."""
    _, state = api.call('GET', 'sys/seal-status')
    if not state['sealed']:
        print('Already unsealed; no shares submitted.')
        return
    if state.get('progress', 0):
        raise RuntimeError('Unseal already in progress; coordinate with custodians before submitting shares.')
    for index in (1, 2):
        share = (OPERATOR / f'unseal-{index}.share').read_text().strip()
        _, state = api.call('POST', 'sys/unseal', {'key': share})
        if index == 1 and not state['sealed']:
            raise RuntimeError('Unexpected threshold: a single share unsealed the service.')
    if state['sealed']:
        raise RuntimeError('Unsealing did not reach readiness.')
    print('PASS: one share insufficient; two local shares unsealed the demonstration instance')


def hidden_share(prompt):
    """Read one share without echo and reject an unsafe interactive-input fallback."""
    if not sys.stdin.isatty():
        raise RuntimeError('An interactive terminal is required; never pipe unseal shares.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        value = getpass.getpass(prompt).strip()
    if not value:
        raise ValueError('An unseal share is required.')
    return value


def unseal_interactive(api):
    """Submit one custodian share with hidden input and report public progress only."""
    _, state = api.call('GET', 'sys/seal-status')
    if not state.get('initialized'):
        raise RuntimeError('Initialize only through the approved one-time procedure.')
    if not state['sealed']:
        print('Already unsealed; no share requested.')
        return
    value = hidden_share('Custodian: enter your share (hidden, never logged): ')
    _, state = api.call('POST', 'sys/unseal', {'key': value})
    print(json.dumps({'sealed': state['sealed'], 'progress': state.get('progress', 0),
                      'threshold': state.get('t')}))


def token(api, root, policy, ttl):
    """Issue a scoped synthetic token for an explicitly authorized operator test."""
    _, result = api.call('POST', 'auth/token/create', {'policies': [policy], 'ttl': ttl,
                         'explicit_max_ttl': ttl, 'renewable': False,
                         'no_default_policy': True, 'no_parent': True}, root)
    if 'default' in result['auth']['policies']:
        raise RuntimeError('Unexpected default policy on test token.')
    return result['auth']['client_token']


def exercise(api):
    """Exercise isolated synthetic Transit policies/keys and retain controlled persistence evidence."""
    fixture_path = OPERATOR / 'synthetic-test.json'
    if fixture_path.exists():
        raise RuntimeError('Synthetic test already recorded; use verify-persistence or inspect before retrying.')
    root = root_token()
    _, mounts = api.call('GET', 'sys/mounts', token=root)
    if 'transit/' not in mounts['data']:
        api.call('POST', 'sys/mounts/transit', {'type': 'transit'}, root)
    elif mounts['data']['transit/']['type'] != 'transit':
        raise RuntimeError('Existing transit mount has an unexpected type.')
    victim, control = 'file-' + str(uuid4()), 'file-' + str(uuid4())
    suffix = uuid4().hex
    runtime_name, delete_name = 'synthetic-runtime-' + suffix, 'synthetic-delete-' + suffix
    fixture = {'victim': victim, 'control': control, 'policies': [runtime_name, delete_name]}
    # Save an exclusive progress record before creating synthetic resources.
    write_secret(fixture_path, json.dumps(fixture).encode())
    for name in [victim, control]:
        api.call('POST', 'transit/keys/' + name, {'type': 'aes256-gcm96', 'exportable': False,
                 'allow_plaintext_backup': False}, root)
        api.call('POST', 'transit/keys/' + name + '/config', {'deletion_allowed': True}, root)
        _, config = api.call('GET', 'transit/keys/' + name, token=root)
        if config['data']['exportable'] or config['data']['allow_plaintext_backup']:
            raise RuntimeError('Unsafe key export settings.')
    api.call('PUT', 'sys/policies/acl/' + runtime_name,
             {'policy': runtime_policy(victim) + '\n' + runtime_policy(control)}, root)
    api.call('PUT', 'sys/policies/acl/' + delete_name, {'policy': deletion_policy(victim)}, root)
    runtime = token(api, root, runtime_name, '1h')
    deletion = token(api, root, delete_name, '15m')
    fixture.update(runtime_token=runtime, deletion_token=deletion)
    plaintext = base64.b64encode(os.urandom(384)).decode()  # Synthetic RSA-sized blob only.
    fixture['synthetic_material'] = plaintext
    for name, field in [(victim, 'victim_ciphertext'), (control, 'control_ciphertext')]:
        _, result = api.call('POST', 'transit/encrypt/' + name, {'plaintext': plaintext}, runtime)
        fixture[field] = result['data']['ciphertext']
        _, opened = api.call('POST', 'transit/decrypt/' + name, {'ciphertext': fixture[field]}, runtime)
        if opened['data']['plaintext'] != plaintext:
            raise RuntimeError('Synthetic round trip failed.')
    # All material stays in the protected operator record, never in backend settings.
    fixture_path.write_text(json.dumps(fixture), encoding='utf-8')
    checks = [
        ('DELETE', 'transit/keys/' + victim, None),
        ('DELETE', 'transit/keys/' + victim + '/soft-delete', None),
        ('POST', 'transit/keys/' + victim + '/config', {'exportable': True}),
        ('POST', 'transit/keys/file-' + str(uuid4()), {'type': 'aes256-gcm96'}),
        ('POST', 'transit/keys/' + victim + '/rotate', {}),
        ('GET', 'transit/export/encryption-key/' + victim, None),
        ('GET', 'transit/backup/' + victim, None),
    ]
    for method, path, body in checks:
        api.call(method, path, body, runtime, expected=(403,))
    for method, path, body in [
        ('DELETE', 'transit/keys/' + control, None),
        ('DELETE', 'transit/keys/' + victim + '/soft-delete', None),
        ('POST', 'transit/keys/' + victim + '/config', {'exportable': True}),
        ('POST', 'transit/decrypt/' + victim, {'ciphertext': fixture['victim_ciphertext']}),
    ]:
        api.call(method, path, body, deletion, expected=(403,))
    api.call('DELETE', 'transit/keys/' + victim, token=deletion)
    api.call('GET', 'transit/keys/' + victim, token=root, expected=(404,))
    api.call('POST', 'transit/decrypt/' + victim, {'ciphertext': fixture['victim_ciphertext']}, runtime,
             expected=(400, 404))
    print('PASS: synthetic round trip, restricted identities and definitive deletion; ciphertext retained for restart verification')


def verify_persistence(api):
    """Check retained synthetic control/deletion evidence after a planned restart."""
    fixture = json.loads((OPERATOR / 'synthetic-test.json').read_text())
    _, opened = api.call('POST', 'transit/decrypt/' + fixture['control'],
                         {'ciphertext': fixture['control_ciphertext']}, fixture['runtime_token'])
    if opened['data']['plaintext'] != fixture['synthetic_material']:
        raise RuntimeError('Persisted control key failed to decrypt.')
    api.call('POST', 'transit/decrypt/' + fixture['victim'], {'ciphertext': fixture['victim_ciphertext']},
             fixture['runtime_token'], expected=(400, 404))
    print('PASS: control key persisted; deleted key still cannot decrypt retained synthetic ciphertext')


def cleanup(api):
    """Remove only recorded synthetic resources through the historical bootstrap context."""
    path = OPERATOR / 'synthetic-test.json'
    fixture = json.loads(path.read_text())
    root = root_token()
    for name in (fixture['victim'], fixture['control']):
        key_name(name)
        status, _ = api.call('GET', 'transit/keys/' + name, token=root, expected=(200, 404))
        if status == 200:
            api.call('DELETE', 'transit/keys/' + name, token=root)
    for name in fixture['policies']:
        if not re.fullmatch(r'synthetic-(runtime|delete)-[0-9a-f]{32}', name):
            raise RuntimeError('Refusing to clean a non-test policy.')
        api.call('DELETE', 'sys/policies/acl/' + name, token=root)
    for key in ('runtime_token', 'deletion_token'):
        api.call('POST', 'auth/token/revoke', {'token': fixture[key]}, root)
    path.unlink()
    print('PASS: synthetic keys, policies and tokens removed; bootstrap root remains operator-only pending recovery review')


def main():
    """Dispatch an explicitly chosen operator action; default health checks do not read credentials."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'status', 'initialize', 'unseal', 'unseal-local',
                                         'exercise', 'verify-persistence', 'cleanup'])
    action = parser.parse_args().action
    if action == 'prepare':
        create_tls(SECRETS)
        print('Created protected local TLS/operator directories. Existing material is never replaced.')
        return
    api = Api()
    if action == 'status':
        status, state = api.call('GET', 'sys/health', expected=(200, 501, 503))
        print(json.dumps({'http_status': status, 'initialized': state['initialized'], 'sealed': state['sealed']}))
    else:
        {'initialize': initialize, 'unseal': unseal_interactive, 'unseal-local': unseal_local, 'exercise': exercise,
         'verify-persistence': verify_persistence, 'cleanup': cleanup}[action](api)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__) +
              ' (secret values and diagnostics withheld).', file=sys.stderr)
        sys.exit(1)
