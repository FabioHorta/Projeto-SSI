"""Restricted OpenBao recovery operator; all sensitive outputs remain local."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('openbao_operator', Path(__file__).with_name('openbao.py'))
bao = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bao)

PROFILE = bao.OPERATOR / 'recovery-login.json'
JOURNAL = bao.OPERATOR / 'recovery-ceremony.json'
TEMP_ROOT = bao.OPERATOR / 'recovered-root.token'
MOUNT = 'kms-recovery'
ROLE = 'recovery-operator'
POLICY = 'kms-recovery-only'


def recovery_policy():
    """Permit only scoped authenticated root-generation and self-token operations."""
    return '\n'.join([
        'path "sys/generate-root-token/attempt" { capabilities = ["read", "update", "delete", "sudo"] }',
        'path "sys/generate-root-token/update" { capabilities = ["update", "sudo"] }',
        'path "auth/token/lookup-self" { capabilities = ["read"] }',
        'path "auth/token/revoke-self" { capabilities = ["update"] }',
    ])


def role_configuration():
    """Require the recovery credential and bound its recovery-only token lifetime."""
    return dict(bind_secret_id=True, secret_id_ttl=0, secret_id_num_uses=0,
                token_ttl=600, token_max_ttl=600, token_explicit_max_ttl=600,
                token_no_default_policy=True, token_policies=[POLICY], token_type='service')


def decode_token(encoded, otp):
    """Decode a root-generation response using its same-length one-time mask."""
    data = base64.b64decode(encoded + '=' * (-len(encoded) % 4), validate=True)
    mask = otp.encode('ascii')
    if not data or len(data) != len(mask):
        raise ValueError('Unexpected root-token encoding.')
    return bytes(a ^ b for a, b in zip(data, mask)).decode('utf-8')


def generation_data(response):
    """Normalize the two supported root-generation response envelope shapes."""
    return response['data'] if isinstance(response.get('data'), dict) else response


def save(path, value):
    # Paths already reserved exclusively inside the protected operator directory.
    """Flush an already-reserved protected progress/profile file without printing its contents."""
    with path.open('w', encoding='utf-8') as stream:
        stream.write(json.dumps(value))
        stream.flush()
        bao.os.fsync(stream.fileno())


def profile():
    """Load the protected recovery login and refuse incomplete provisioning."""
    result = json.loads(PROFILE.read_text())
    if not result.get('role_id') or not result.get('secret_id'):
        raise RuntimeError('Recovery provisioning is incomplete; preserve its files and inspect.')
    return result


def provision(api):
    """Create the recovery-only identity once through the initial authorized bootstrap context."""
    if PROFILE.exists():
        raise RuntimeError('Recovery profile already exists; refusing to overwrite it.')
    root = bao.root_token()
    _, mounts = api.call('GET', 'sys/auth', token=root)
    if MOUNT + '/' in mounts['data']:
        raise RuntimeError('Recovery auth mount already exists; refusing to replace it.')
    status, _ = api.call('GET', 'sys/policies/acl/' + POLICY, token=root, expected=(200, 404))
    if status != 404:
        raise RuntimeError('Recovery policy already exists; refusing to replace it.')
    bao.write_exclusive(PROFILE, b'{}')
    progress = {'status': 'provisioning', 'bootstrap_fingerprint': hashlib.sha256(root.encode()).hexdigest()}
    save(PROFILE, progress)
    api.call('POST', 'sys/auth/' + MOUNT, {'type': 'approle',
             'description': 'Operator recovery only; requires the unseal-share quorum'}, root)
    api.call('PUT', 'sys/policies/acl/' + POLICY, {'policy': recovery_policy()}, root)
    api.call('POST', f'auth/{MOUNT}/role/{ROLE}', role_configuration(), root)
    _, result = api.call('GET', f'auth/{MOUNT}/role/{ROLE}/role-id', token=root)
    progress['role_id'] = result['data']['role_id']
    save(PROFILE, progress)
    _, result = api.call('POST', f'auth/{MOUNT}/role/{ROLE}/secret-id', {}, root)
    progress.update(secret_id=result['data']['secret_id'],
                    secret_id_accessor=result['data']['secret_id_accessor'], status='provisioned')
    save(PROFILE, progress)
    print('PASS: recovery-only AppRole provisioned; protected login profile saved without displaying values')


def login(api, credentials):
    """Require the exact recovery policy and bounded lifetime from authenticated login."""
    _, result = api.call('POST', f'auth/{MOUNT}/login',
                         {'role_id': credentials['role_id'], 'secret_id': credentials['secret_id']})
    auth = result['auth']
    if set(auth['policies']) != {POLICY} or not 0 < auth['lease_duration'] <= 600:
        raise RuntimeError('Unexpected recovery-token policies or lifetime.')
    return auth['client_token']


def share(index, local):
    """Read a hidden custodian share, or a local file only for the explicit demo mode."""
    if local:
        return (bao.OPERATOR / f'unseal-{index}.share').read_text().strip()
    return bao.hidden_share(f'Custodian {index}: enter your share (hidden, never logged): ')


def verify(api, local=False, action=None):
    """Recover temporary root with a quorum, run optional approved maintenance and revoke it."""
    credentials = profile()
    if JOURNAL.exists() or TEMP_ROOT.exists():
        raise RuntimeError('An earlier recovery record exists; inspect it before another ceremony.')
    session = login(api, credentials)
    own_nonce = None
    finished = False
    try:
        for method, path, body in [
            ('POST', 'auth/token/create', {'policies': ['root']}),
            ('PUT', 'sys/policies/acl/not-permitted', {'policy': 'path "*" { capabilities = ["sudo"] }'}),
            ('GET', 'transit/keys/not-permitted', None),
        ]:
            api.call(method, path, body, session, expected=(403,))
        _, attempt = api.call('GET', 'sys/generate-root-token/attempt', token=session)
        attempt = generation_data(attempt)
        if attempt.get('started'):
            raise RuntimeError('A recovery ceremony is already in progress; do not interfere.')
        bao.write_exclusive(JOURNAL, b'{}')
        _, attempt = api.call('POST', 'sys/generate-root-token/attempt', {}, session)
        attempt = generation_data(attempt)
        own_nonce = attempt['nonce']
        save(JOURNAL, {'nonce': own_nonce, 'otp': attempt['otp'], 'status': 'started'})
        if attempt['required'] != 2:
            raise RuntimeError('Unexpected recovery threshold.')
        _, first = api.call('POST', 'sys/generate-root-token/update',
                            {'nonce': own_nonce, 'key': share(1, local)}, session)
        first = generation_data(first)
        if first['complete']:
            raise RuntimeError('One share unexpectedly completed recovery.')
        # Reserve the sensitive output before submitting the final share.
        bao.write_exclusive(TEMP_ROOT, b'')
        _, result = api.call('POST', 'sys/generate-root-token/update',
                             {'nonce': own_nonce, 'key': share(2, local)}, session)
        result = generation_data(result)
        if not result['complete']:
            raise RuntimeError('Two shares failed to complete recovery.')
        # Persist server output before decoding, preserving recovery evidence on failure.
        save(JOURNAL, {'nonce': own_nonce, 'otp': attempt['otp'], 'result': result})
        recovered = decode_token(result['encoded_token'], attempt['otp'])
        with TEMP_ROOT.open('w', encoding='utf-8') as stream:
            stream.write(recovered)
            stream.flush()
            bao.os.fsync(stream.fileno())
        _, identity = api.call('GET', 'auth/token/lookup-self', token=recovered)
        if 'root' not in identity['data']['policies']:
            raise RuntimeError('Recovered token does not have root authority.')
        # Only trusted local tooling supplies an allowlisted Python maintenance
        # callback. It receives temporary authority, never a permanent root file.
        try:
            if action is not None:
                action(api, recovered)
        finally:
            api.call('POST', 'auth/token/revoke-self', {}, recovered)
            api.call('GET', 'auth/token/lookup-self', token=recovered, expected=(403,))
            TEMP_ROOT.unlink()
            JOURNAL.unlink()
        credentials['verified_at'] = datetime.now(timezone.utc).isoformat()
        credentials['local_demo_only'] = local
        save(PROFILE, credentials)
        finished = True
        print('PASS: restricted login, denied direct administration, two-share root recovery and immediate temporary-root revocation')
        if local:
            print('LIMITATION: local demonstration used two locally held shares, not independent custodians.')
    finally:
        # Never cancel someone else's ceremony. Leave failed progress material intact.
        if not finished and own_nonce:
            try:
                _, active = api.call('GET', 'sys/generate-root-token/attempt', token=session)
                active = generation_data(active)
                if active.get('started') and active.get('nonce') == own_nonce:
                    api.call('DELETE', 'sys/generate-root-token/attempt', token=session)
            except Exception:
                pass
        api.call('POST', 'auth/token/revoke-self', {}, session)


def retire_bootstrap(api, local=False):
    """Verify recovery, retire the initial root and prove the recovery path remains usable."""
    credentials = profile()
    if not credentials.get('verified_at'):
        raise RuntimeError('Verify the authenticated recovery ceremony before root revocation.')
    root = bao.root_token()
    if hashlib.sha256(root.encode()).hexdigest() != credentials['bootstrap_fingerprint']:
        raise RuntimeError('Bootstrap credential differs from the reviewed recovery setup.')
    # Re-test current login before revoking the administrative fallback.
    session = login(api, credentials)
    api.call('GET', 'sys/generate-root-token/attempt', token=session)
    api.call('POST', 'auth/token/revoke-self', {}, session)
    api.call('POST', 'auth/token/revoke-self', {}, root)
    api.call('GET', 'auth/token/lookup-self', token=root, expected=(403,))
    credentials['bootstrap_revoked'] = True
    save(PROFILE, credentials)
    # This verification has no dependency on the now-revoked bootstrap token/file.
    verify(api, local=local)
    (bao.OPERATOR / 'bootstrap-root.token').unlink()
    print('PASS: bootstrap root revoked, recovery re-tested without it, revoked bootstrap file removed')


def main():
    """Dispatch explicit recovery/retirement operations with their administrative safeguards."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['provision', 'verify', 'retire-bootstrap'])
    parser.add_argument('--local-demo', action='store_true',
                        help='Read two local shares for the explicitly labelled demonstration only.')
    parser.add_argument('--confirm-retire-bootstrap', action='store_true',
                        help='Explicit operator confirmation after approval of irreversible bootstrap-token revocation.')
    args = parser.parse_args()
    api = bao.Api()
    if args.action == 'provision':
        provision(api)
    elif args.action == 'verify':
        verify(api, local=args.local_demo)
    else:
        if not args.confirm_retire_bootstrap:
            raise RuntimeError('Explicit approval and --confirm-retire-bootstrap are required before revocation.')
        retire_bootstrap(api, local=args.local_demo)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__) +
              ' (sensitive values and API diagnostics withheld).', file=sys.stderr)
        sys.exit(1)
