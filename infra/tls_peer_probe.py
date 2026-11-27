"""Dependency-free TLS handshake probe for an isolated diagnostic container."""
import hashlib
import hmac
import json
import math
import re
import socket
import ssl
import sys
import time

OUTCOMES = {'PASS', 'INPUT_FAILED', 'CA_UNAVAILABLE', 'TLS_FAILED',
            'TIMEOUT', 'CONNECTION_FAILED', 'CERTIFICATE_MISMATCH'}


def probe(host, port, ca_file, expected_sha256, *, timeout=5):
    """Verify a bounded TLS handshake and compare the peer certificate fingerprint without HTTP."""
    if (not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', host)
            or type(port) is not int or not 1 <= port <= 65535
            or not isinstance(expected_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_sha256)
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 15):
        return 'INPUT_FAILED'
    try:
        context = ssl.create_default_context(cafile=str(ca_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (OSError, ValueError):
        return 'CA_UNAVAILABLE'
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return 'TIMEOUT'
            connection.settimeout(remaining)
            with context.wrap_socket(connection, server_hostname=host) as secure:
                actual = hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest()
                return 'PASS' if hmac.compare_digest(actual, expected_sha256) else 'CERTIFICATE_MISMATCH'
    except ssl.SSLError:
        return 'TLS_FAILED'
    except TimeoutError:
        return 'TIMEOUT'
    except OSError:
        return 'CONNECTION_FAILED'


def main():
    """Accept one bounded diagnostic input and emit only a recognized TLS outcome."""
    try:
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise ValueError
        values = json.loads(raw)
        if set(values) != {'host', 'port', 'expected_sha256', 'timeout'}:
            raise ValueError
        outcome = probe(values['host'], values['port'], '/ca.pem', values['expected_sha256'], timeout=values['timeout'])
    except Exception:
        outcome = 'INPUT_FAILED'
    print(outcome)
    return 0 if outcome == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
