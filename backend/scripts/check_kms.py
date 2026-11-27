"""Internal synthetic test client. Input/output are captured by infra/check-kms.py."""
import base64
import json
from pathlib import Path
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.kms import TransitKms, KmsUnavailable


def must_fail(action):
    """Require a safe KMS rejection for a forbidden or corrupted synthetic operation."""
    try:
        action()
    except KmsUnavailable:
        return
    raise AssertionError('A forbidden/invalid KMS operation succeeded.')


def main():
    """Run the captured historical adapter fixture without printing credentials."""
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise ValueError('Oversized test input')
    fixture = json.loads(raw)
    kms = TransitKms(endpoint='https://openbao:8200', token=fixture['token'], ca_file=Path('/ca.pem'))
    identifier = UUID(fixture['file_id'])
    if fixture['stage'] == 'destroyed':
        must_fail(lambda: kms.unwrap(identifier, fixture['ciphertext']))
        print(json.dumps({'success': True}))
        return
    wrapper = base64.b64decode(fixture['wrapper'], validate=True)
    envelope = kms.wrap(identifier, wrapper)
    if kms.unwrap(identifier, envelope) != wrapper:
        raise AssertionError('Wrapped-key round trip changed bytes.')
    must_fail(lambda: kms.unwrap(UUID(fixture['other_id']), envelope))
    prefix, version, value = envelope.split(':', 2)
    damaged = bytearray(base64.b64decode(value, validate=True))
    damaged[-1] ^= 1
    altered = prefix + ':' + version + ':' + base64.b64encode(damaged).decode()
    must_fail(lambda: kms.unwrap(identifier, altered))
    # Ciphertext is returned only to the capturing operator harness, never logged.
    print(json.dumps({'success': True, 'ciphertext': envelope}))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('FAILED: KMS test client; sensitive diagnostics withheld.', file=sys.stderr)
        sys.exit(1)
