"""Provision isolated KMS workload identities through bounded root recovery."""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID, uuid4

spec = importlib.util.spec_from_file_location('kms_recovery', Path(__file__).with_name('openbao-recovery.py'))
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)
bao = recovery.bao
DIRECTORY = bao.SECRETS / 'workloads'
MOUNT = 'kms-workloads'
IMAGE = 'python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b'


def policy(role):
    """Build the explicit runtime/provisioner ACL for the dedicated application Transit engine."""
    paths = {
        'auth/token/lookup-self': {'capabilities': ['read']},
        'auth/token/revoke-self': {'capabilities': ['update']},
    }
    if role == 'runtime':
        for action in ('encrypt', 'decrypt'):
            paths['transit/' + action + '/file-*'] = {'capabilities': ['update']}
    elif role == 'provisioner':
        # One segment separates key creation from subpaths in the app-only mount.
        # KeyProvisioner additionally enforces canonical file UUID names.
        paths['transit/keys/+'] = {'capabilities': ['create', 'update', 'read'],
            'allowed_parameters': {'type': ['aes256-gcm96'], 'exportable': [False],
                                   'allow_plaintext_backup': [False]}}
        paths['transit/keys/+/config'] = {'capabilities': ['update'],
            'required_parameters': ['deletion_allowed'], 'allowed_parameters': {'deletion_allowed': [True]}}
        for suffix in ('rotate', 'soft-delete', 'soft-delete-restore', 'import', 'import_version'):
            paths['transit/keys/+/' + suffix] = {'capabilities': ['deny']}
        for prefix in ('export', 'backup', 'restore', 'byok-export'):
            paths['transit/' + prefix + '/*'] = {'capabilities': ['deny']}
    elif role == 'deleter':
        # Read proves absence after deletion; no create/update means it can never
        # recreate a key or flip deletion_allowed, and it has no encrypt/decrypt.
        paths['transit/keys/+'] = {'capabilities': ['read', 'delete']}
        for suffix in ('config', 'rotate', 'soft-delete', 'soft-delete-restore', 'import', 'import_version'):
            paths['transit/keys/+/' + suffix] = {'capabilities': ['deny']}
        for prefix in ('export', 'backup', 'restore', 'byok-export', 'encrypt', 'decrypt'):
            paths['transit/' + prefix + '/*'] = {'capabilities': ['deny']}
    else:
        raise ValueError('Unknown workload role.')
    return json.dumps({'path': paths})


def role_config(role):
    """Set distinct workload policy/token limits without default policy or credential expiry."""
    ttl = 3600 if role == 'runtime' else 900
    return {'bind_secret_id': True, 'secret_id_ttl': 0, 'secret_id_num_uses': 0,
            'token_ttl': ttl, 'token_max_ttl': ttl, 'token_explicit_max_ttl': ttl,
            'token_no_default_policy': True, 'token_policies': ['cloud-kms-' + role], 'token_type': 'service'}


def bootstrap(api, root):
    """Create separate workload identities through temporary administration and exclusive profiles."""
    if DIRECTORY.exists():
        raise RuntimeError('Workload credentials/progress already exist; refusing overwrite.')
    _, mounts = api.call('GET', 'sys/auth', token=root)
    if MOUNT + '/' in mounts['data']:
        raise RuntimeError('Workload mount already exists; refusing to replace it.')
    for role in ('runtime', 'provisioner'):
        status, _ = api.call('GET', 'sys/policies/acl/cloud-kms-' + role, token=root, expected=(200, 404))
        if status != 404:
            raise RuntimeError('Workload policy already exists; review before changing it.')
    bao.protect_directory(DIRECTORY)
    bao.write_secret(DIRECTORY / 'setup-progress.json', b'{"status":"started"}')
    api.call('POST', 'sys/auth/' + MOUNT, {'type': 'approle',
             'description': 'Separate application runtime and trusted provisioning identities'}, root)
    for role in ('runtime', 'provisioner'):
        api.call('PUT', 'sys/policies/acl/cloud-kms-' + role, {'policy': policy(role)}, root)
        path = f'auth/{MOUNT}/role/{role}'
        api.call('POST', path, role_config(role), root)
        _, identity = api.call('GET', path + '/role-id', token=root)
        target = DIRECTORY / (role + '.json')
        bao.write_secret(target, b'{}')
        _, credential = api.call('POST', path + '/secret-id', {}, root)
        recovery.save(target, {'role_id': identity['data']['role_id'],
                               'secret_id': credential['data']['secret_id'],
                               'secret_id_accessor': credential['data']['secret_id_accessor'],
                               'policy': 'cloud-kms-' + role, 'max_ttl': role_config(role)['token_ttl']})
    recovery.save(DIRECTORY / 'setup-progress.json', {'status': 'complete'})
    print('PASS: separate workload identities provisioned; protected profiles saved without printing secrets')


def login(api, role):
    """Authenticate one protected workload profile and require its exact policy/lifetime."""
    value = json.loads((DIRECTORY / (role + '.json')).read_text())
    _, result = api.call('POST', 'auth/' + MOUNT + '/login',
                         {'role_id': value['role_id'], 'secret_id': value['secret_id']})
    auth = result['auth']
    if auth['policies'] != ['cloud-kms-' + role] or not 0 < auth['lease_duration'] <= role_config(role)['token_ttl']:
        raise RuntimeError('Unexpected workload policy/TTL.')
    return auth['client_token']


def repair(api, root):
    """Migrate only our known initial policy and clean the recorded synthetic key."""
    desired = json.loads(policy('provisioner'))
    previous = json.loads(policy('provisioner'))
    previous['path']['transit/keys/file-*'] = previous['path'].pop('transit/keys/+')
    _, current = api.call('GET', 'sys/policies/acl/cloud-kms-provisioner', token=root)
    stored = json.loads(current['data']['policy'])
    if stored not in (desired, previous):
        raise RuntimeError('Provisioner policy differs from our known versions; refusing overwrite.')
    if stored != desired:
        api.call('PUT', 'sys/policies/acl/cloud-kms-provisioner', {'policy': json.dumps(desired)}, root)
    record = DIRECTORY / 'synthetic-test.json'
    if record.exists():
        marker = json.loads(record.read_text())
        if set(marker) != {'file_id'} or str(UUID(marker['file_id'])) != marker['file_id']:
            raise RuntimeError('Unexpected test marker; refusing cleanup.')
        path = 'transit/keys/file-' + marker['file_id']
        status, existing = api.call('GET', path, token=root, expected=(200, 404))
        if status == 200:
            data = existing['data']
            if data['type'] != 'aes256-gcm96' or data['exportable'] or data['allow_plaintext_backup']:
                raise RuntimeError('Unexpected test-key configuration; refusing cleanup.')
            provisioner = login(api, 'provisioner')
            try:
                api.call('POST', path + '/config', {'deletion_allowed': True}, provisioner)
            finally:
                api.call('POST', 'auth/token/revoke-self', {}, provisioner)
            api.call('DELETE', path, token=root)
            api.call('GET', path, token=root, expected=(404,))
        record.unlink()
    print('PASS: single-segment provisioning policy applied; recorded interrupted synthetic test cleaned')


def exercise(api, root):
    """Test real adapters and denied capabilities, then clean only recorded synthetic resources."""
    identifier = uuid4()
    name = 'file-' + str(identifier)
    runtime, provisioner = login(api, 'runtime'), login(api, 'provisioner')
    record = DIRECTORY / 'synthetic-test.json'
    bao.write_secret(record, json.dumps({'file_id': str(identifier)}).encode())
    try:
        # Test actual AppRoleSession/KeyProvisioner/TransitKms code in isolation.
        mounts = [(bao.SECRETS / 'tls/ca.pem', '/ca.pem'),
                  (bao.ROOT / 'backend/app/kms.py', '/work/app/kms.py'),
                  (bao.ROOT / 'backend/app/kms_workloads.py', '/work/app/kms_workloads.py'),
                  (bao.ROOT / 'backend/scripts/check_kms_workloads.py', '/work/scripts/check.py')]
        args = ['docker', 'run', '--rm', '-i', '--pull', 'never', '--user', '65532:65532',
                '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--pids-limit', '32', '--memory', '64m', '--network', 'perdeu-se-na-cloud_kms']
        for source, target in mounts:
            args += ['--mount', f'type=bind,source={source.resolve()},target={target},readonly']
        args += [IMAGE, 'python', '-B', '/work/scripts/check.py']
        payload = {'file_id': str(identifier), 'runtime': json.loads((DIRECTORY / 'runtime.json').read_text()),
                   'provisioner': json.loads((DIRECTORY / 'provisioner.json').read_text())}
        result = subprocess.run(args, input=json.dumps(payload).encode(), capture_output=True, timeout=90)
        if result.returncode:
            raise RuntimeError('Live workload adapter test failed; sensitive diagnostics withheld.')
        for method, path, body, token in [
            ('DELETE', 'transit/keys/' + name, None, runtime),
            ('POST', 'transit/keys/' + name + '/config', {'exportable': True}, runtime),
            ('POST', 'transit/keys/file-' + str(uuid4()), {'type': 'aes256-gcm96'}, runtime),
            ('POST', 'transit/keys/file-' + str(uuid4()), {'type': 'rsa-3072'}, provisioner),
            ('POST', 'transit/keys/' + name + '/config', {'exportable': True}, provisioner),
            ('POST', 'transit/keys/' + name + '/config', {'allow_plaintext_backup': True}, provisioner),
            ('POST', 'transit/keys/' + name + '/rotate', {}, provisioner),
            ('DELETE', 'transit/keys/' + name, None, provisioner),
            ('POST', 'transit/encrypt/' + name, {'plaintext': base64.b64encode(os.urandom(384)).decode()}, provisioner),
            ('GET', 'transit/export/encryption-key/' + name, None, provisioner),
            ('POST', 'auth/token/create', {'policies': ['root']}, provisioner),
        ]:
            api.call(method, path, body, token, expected=(403,))
        print('PASS: actual workload adapters provision/wrap/unwrap; unsafe creation, export, rotation, deletion and escalation denied')
    finally:
        status, _ = api.call('GET', 'transit/keys/' + name, token=root, expected=(200, 404))
        if status == 200:
            api.call('DELETE', 'transit/keys/' + name, token=root)
        for token in (runtime, provisioner):
            api.call('POST', 'auth/token/revoke', {'token': token}, root)
        record.unlink()


def main():
    """Dispatch an explicitly selected maintenance action through bounded administrative recovery."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['bootstrap', 'exercise', 'repair'])
    parser.add_argument('--local-demo', action='store_true', help='Use the explicitly labelled local-share ceremony.')
    args = parser.parse_args()
    recovery.verify(bao.Api(), local=args.local_demo,
                    action={'bootstrap': bootstrap, 'exercise': exercise, 'repair': repair}[args.action])


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__) +
              ' (secret values withheld).', file=sys.stderr)
        sys.exit(1)
