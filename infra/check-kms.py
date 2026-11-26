"""Historical bootstrap-root KMS harness; use infra/kms-workloads.py for the reviewed current exercise."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

spec = importlib.util.spec_from_file_location('kms_operator', Path(__file__).with_name('openbao.py'))
bao = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bao)
IMAGE = 'python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b'


def client(fixture):
    """Run the captured historical KMS test fixture in a restricted internal-network container."""
    mounts = [(bao.SECRETS / 'tls/ca.pem', '/ca.pem'),
              (bao.ROOT / 'backend/app/kms.py', '/work/app/kms.py'),
              (bao.ROOT / 'backend/scripts/check_kms.py', '/work/scripts/check_kms.py')]
    args = ['docker', 'run', '--rm', '-i', '--pull', 'never', '--user', '65532:65532',
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--pids-limit', '32', '--memory', '64m', '--network', 'perdeu-se-na-cloud_kms']
    for source, target in mounts:
        args += ['--mount', f'type=bind,source={source.resolve()},target={target},readonly']
    args += [IMAGE, 'python', '-B', '/work/scripts/check_kms.py']
    result = subprocess.run(args, input=json.dumps(fixture).encode(), capture_output=True,
                            cwd=bao.ROOT, timeout=90)
    if result.returncode:
        raise RuntimeError('KMS integration client failed; sensitive diagnostics withheld.')
    response = json.loads(result.stdout)
    if not response.get('success'):
        raise RuntimeError('KMS integration result was not successful.')
    return response


def main():
    """Exercise historical bootstrap-dependent synthetic keys; unsuitable after bootstrap retirement."""
    api = bao.Api()
    root = bao.root_token()  # Administrative preparation only; never passed to client.
    identifier, other = uuid4(), uuid4()
    names = ['file-' + str(identifier), 'file-' + str(other)]
    policy = 'synthetic-kms-adapter-' + uuid4().hex
    record = bao.OPERATOR / 'kms-adapter-test.json'
    bao.write_secret(record, json.dumps({'keys': names, 'policy': policy}).encode())
    runtime = None
    try:
        for name in names:
            api.call('POST', 'transit/keys/' + name, {'type': 'aes256-gcm96',
                     'exportable': False, 'allow_plaintext_backup': False}, root)
            api.call('POST', 'transit/keys/' + name + '/config', {'deletion_allowed': True}, root)
        rules = '\n'.join(bao.runtime_policy(name) for name in names)
        api.call('PUT', 'sys/policies/acl/' + policy, {'policy': rules}, root)
        runtime = bao.token(api, root, policy, '1h')
        # A random RSA-sized blob exercises wrapping; this is not a real DEK/RSA test.
        fixture = {'stage': 'roundtrip', 'file_id': str(identifier), 'other_id': str(other),
                   'wrapper': base64.b64encode(os.urandom(384)).decode(), 'token': runtime}
        result = client(fixture)
        print('PASS: actual backend KMS adapter round trip; wrong-file and tampered envelopes rejected')
        api.call('DELETE', 'transit/keys/' + names[0], token=root)
        client({'stage': 'destroyed', 'file_id': str(identifier),
                'ciphertext': result['ciphertext'], 'token': runtime})
        print('PASS: actual backend adapter fails closed after synthetic KE destruction')
    finally:
        for name in names:
            status, _ = api.call('GET', 'transit/keys/' + name, token=root, expected=(200, 404))
            if status == 200:
                api.call('DELETE', 'transit/keys/' + name, token=root)
        api.call('DELETE', 'sys/policies/acl/' + policy, token=root)
        if runtime:
            api.call('POST', 'auth/token/revoke', {'token': runtime}, root)
        record.unlink()
        print('Synthetic keys/policy/token removed; bootstrap root not revoked or changed.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__) +
              ' (secret values withheld).', file=sys.stderr)
        sys.exit(1)
