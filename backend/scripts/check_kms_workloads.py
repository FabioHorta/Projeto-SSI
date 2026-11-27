"""Synthetic workload test; run only through the capturing operator harness."""
import json
import os
from pathlib import Path
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.kms import TransitKms
from app.kms_workloads import AppRoleSession, KeyProvisioner


def main():
    """Exercise actual workload adapters from a bounded captured synthetic stdin fixture."""
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise ValueError('Oversized fixture')
    fixture = json.loads(raw)
    sessions = {}
    for role in ('runtime', 'provisioner'):
        profile = fixture[role]
        sessions[role] = AppRoleSession(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
            role_id=profile['role_id'], secret_id=profile['secret_id'], policy=profile['policy'], max_ttl=profile['max_ttl'])
    key = UUID(fixture['file_id'])
    provisioner = KeyProvisioner(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'),
                                 token_provider=sessions['provisioner'].get_token)
    provisioner.ensure_key(key)
    provisioner.ensure_key(key)
    kms = TransitKms(endpoint='https://openbao:8200', ca_file=Path('/ca.pem'), token_provider=sessions['runtime'].get_token)
    value = os.urandom(384)
    wrapped = kms.wrap(key, value)
    if kms.unwrap(key, wrapped) != value:
        raise AssertionError('Workload round trip failed')
    # Re-authentication is explicit; operation retries remain the caller's job.
    previous = sessions['runtime'].get_token()
    sessions['runtime'].invalidate()
    if kms.unwrap(key, wrapped) != value:
        raise AssertionError('Workload re-authentication failed')
    sessions['runtime']._json_request('POST', 'auth/token/revoke-self', {}, previous, expected=(204,))
    # Revoke short-lived helper sessions explicitly, not just on TTL expiry.
    for session in sessions.values():
        session._json_request('POST', 'auth/token/revoke-self', {}, session.get_token(), expected=(204,))
    print('PASS: workload sessions and provisioning')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('FAILED: workload adapter fixture (sensitive diagnostics withheld)', file=sys.stderr)
        sys.exit(1)
