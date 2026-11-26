"""Temporary TLS probes with public CA only and owned-container cleanup."""
import json
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from tls_peer_probe import OUTCOMES

IMAGE = 'python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b'
TARGETS = {'minio': ('minio', 9000, 'perdeu-se-na-cloud_storage'),
           'openbao': ('openbao', 8200, 'perdeu-se-na-cloud_kms')}
WORKER = Path(__file__).with_name('tls_peer_probe.py')


def _cleanup(container_id, name, marker):
    """Remove only the known probe ID or an ownership-verified random name after uncertain creation."""
    try:
        if container_id is None:
            # Creation acknowledgement may have been lost. Inspect only our
            # random name and verify its ownership label before removing it.
            inspected = subprocess.run(['docker', 'inspect', '--format', '{{json .Config.Labels}}', name],
                                       capture_output=True, timeout=10)
            if inspected.returncode:
                return False
            labels = json.loads(inspected.stdout)
            if not isinstance(labels, dict) or labels.get('cloud.certcheck.owner') != marker:
                return False
            container_id = name
        removed = subprocess.run(['docker', 'rm', '-f', container_id], capture_output=True, timeout=10)
        return removed.returncode == 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def check_live(service, ca_file, expected_sha256):
    """Run a bounded isolated TLS probe using public CA input and require confirmed owned cleanup."""
    if service not in TARGETS or not isinstance(expected_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_sha256):
        return 'INPUT_FAILED'
    try:
        ca_file = Path(ca_file).resolve(strict=True)
        worker = WORKER.resolve(strict=True)
        if not ca_file.is_file() or not worker.is_file():
            return 'INPUT_FAILED'
    except (OSError, ValueError, TypeError):
        return 'INPUT_FAILED'
    host, port, network = TARGETS[service]
    marker = uuid4().hex
    name = 'cloud-cert-check-' + marker
    container_id = None
    outcome = 'CONTAINER_FAILED'
    args = ['docker', 'create', '-i', '--pull', 'never', '--name', name,
            '--label', 'cloud.certcheck.owner=' + marker,
            '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--user', '65532:65532', '--pids-limit', '16', '--memory', '64m',
            '--network', network,
            '--mount', f'type=bind,source={ca_file},target=/ca.pem,readonly',
            '--mount', f'type=bind,source={worker},target=/probe.py,readonly',
            '--entrypoint', 'python', IMAGE, '-B', '/probe.py']
    try:
        created = subprocess.run(args, capture_output=True, timeout=10)
        identifier = created.stdout.decode('ascii').strip()
        if created.returncode == 0 and re.fullmatch(r'[0-9a-f]{64}', identifier):
            container_id = identifier
            payload = json.dumps({'host': host, 'port': port, 'expected_sha256': expected_sha256, 'timeout': 5}).encode()
            result = subprocess.run(['docker', 'start', '-a', '-i', container_id], input=payload,
                                    capture_output=True, timeout=15)
            reported = result.stdout.decode('ascii').strip()
            if reported in OUTCOMES and result.returncode == (0 if reported == 'PASS' else 1):
                outcome = reported
    except subprocess.TimeoutExpired:
        outcome = 'TIMEOUT'
    except (OSError, UnicodeError):
        outcome = 'CONTAINER_FAILED'
    finally:
        if not _cleanup(container_id, name, marker):
            outcome = 'CLEANUP_UNCONFIRMED'
    return outcome
