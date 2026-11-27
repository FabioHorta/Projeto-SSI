"""Inspect local storage configuration, Git exclusions and service health without exposing credentials."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess

REQUIRED = (
    'POSTGRES_DB', 'POSTGRES_USER', 'POSTGRES_PASSWORD', 'POSTGRES_PORT',
    'MINIO_ROOT_USER', 'MINIO_ROOT_PASSWORD', 'MINIO_API_PORT', 'MINIO_CONSOLE_PORT',
)
PORTS = ('POSTGRES_PORT', 'MINIO_API_PORT', 'MINIO_CONSOLE_PORT')
COMMAND_TIMEOUT = 15


def parse_env(text):
    """Support generated KEY=value and simple quoted values, not interpolation."""
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)', line)
        if not match:
            raise ValueError('Unsupported configuration syntax')
        key, value = match.groups()
        if key in values:
            raise ValueError('Duplicate variable')
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError('Unclosed quote')
            value = value[1:-1]
        else:
            value = re.split(r'\s+#', value, maxsplit=1)[0].rstrip()
        if '$' in value or '\\' in value:
            raise ValueError('Interpolation and escapes are unsupported')
        values[key] = value
    return values


def command(args, root, env):
    """Run a bounded diagnostic command with captured output; return no result on failure."""
    try:
        return subprocess.run(args, cwd=root, env=env, text=True,
                              capture_output=True, timeout=COMMAND_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None


def parse_services(text):
    """Normalize Compose JSON output into validated service rows."""
    try:
        data = json.loads(text)
        rows = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError('Unexpected service output')
    return rows


def service_healthy(rows, name):
    """Require every matching service instance to be running and healthy."""
    matching = [row for row in rows if row.get('Service') == name]
    return bool(matching) and all(row.get('State') == 'running' and row.get('Health') == 'healthy'
                                  for row in matching)


def port_number(value):
    """Accept only a valid TCP port number."""
    try:
        number = int(value)
        return number if 1 <= number <= 65535 else None
    except (TypeError, ValueError):
        return None


def check_environment(root, timeout):
    """Collect sanitized environment/Git/Compose/health/TCP diagnostics without changing services."""
    results = []
    def report(status, message):
        results.append((status, message))

    values = {}
    env_ok = False
    try:
        values = parse_env((root / '.env').read_text(encoding='utf-8-sig'))
        for key in REQUIRED:
            value = values.get(key, '')
            if not value or value.startswith(('CHANGE_ME', 'YOUR_')):
                report('FAIL', key + ' is missing, empty, or a placeholder.')
        env_ok = all(values.get(key) and not values[key].startswith(('CHANGE_ME', 'YOUR_')) for key in REQUIRED)
        if env_ok:
            report('PASS', 'Required .env variables are populated; values hidden.')
    except (OSError, UnicodeError, ValueError):
        report('FAIL', '.env missing/unreadable or unsupported syntax. Use setup-local.py format; values hidden.')

    # Resolve the fixed local Compose file with .env, not unrelated shell overrides.
    env = {key: value for key, value in os.environ.items()
           if key not in REQUIRED and not key.startswith('COMPOSE_')}
    ignored = command(['git', 'check-ignore', '--quiet', '--no-index', '.env'], root, env)
    tracked = command(['git', 'ls-files', '--', '.env', 'data/', 'uploads/', 'backups/', 'secrets/'], root, env)
    if ignored is None or tracked is None or tracked.returncode != 0:
        report('FAIL', 'Cannot verify Git tracking and ignore rules.')
    else:
        report('PASS' if ignored.returncode == 0 else 'FAIL',
               '.env ignore rule present.' if ignored.returncode == 0 else '.env is not ignored by Git.')
        report('FAIL' if tracked.stdout.strip() else 'PASS',
               'Local credentials/runtime paths contain tracked files.' if tracked.stdout.strip()
               else '.env and local runtime paths are not tracked by Git.')
    for folder in ('data', 'uploads', 'backups', 'secrets'):
        result = command(['git', 'check-ignore', '--quiet', '--no-index', folder + '/diagnostic-placeholder'], root, env)
        report('PASS' if result is not None and result.returncode == 0 else 'FAIL',
               'Git ignore coverage for ' + folder + '/ ' +
               ('confirmed.' if result is not None and result.returncode == 0 else 'could not be confirmed.'))

    info = command(['docker', 'info', '--format', '{{.OSType}}'], root, env)
    engine_ok = info is not None and info.returncode == 0 and info.stdout.strip() == 'linux'
    report('PASS' if engine_ok else 'FAIL', 'Docker Linux engine responds.' if engine_ok
           else 'Docker Linux engine unavailable; check Docker installation, access, context and startup.')

    base = ['docker', 'compose', '--env-file', str(root / '.env'), '-f', str(root / 'compose.yaml')]
    config_ok = False
    if env_ok:
        config = command(base + ['config', '--quiet'], root, env)
        config_ok = config is not None and config.returncode == 0
        report('PASS' if config_ok else 'FAIL', 'Compose configuration valid.' if config_ok
               else 'Compose validation failed or timed out; check local configuration. Raw output hidden.')
    else:
        report('WARN', 'Compose validation skipped until .env is corrected.')

    if engine_ok and config_ok:
        services = command(base + ['ps', '--all', '--format', 'json'], root, env)
        try:
            if services is None or services.returncode != 0:
                raise ValueError('Service query failed')
            rows = parse_services(services.stdout)
            for name in ('postgres', 'minio'):
                healthy = service_healthy(rows, name)
                report('PASS' if healthy else 'FAIL', name + (' is running and healthy.' if healthy
                       else ' is absent, stopped, starting, or unhealthy.'))
        except (ValueError, TypeError):
            report('FAIL', 'Cannot determine service health from Compose output.')
    else:
        report('WARN', 'Service health query skipped until Docker/configuration checks pass.')

    numbers = [port_number(values.get(key)) for key in PORTS]
    if len([p for p in numbers if p is not None]) != len(set(p for p in numbers if p is not None)):
        report('FAIL', 'Configured service ports overlap.')
    for key, port in zip(PORTS, numbers):
        if port is None:
            report('FAIL', key + ' must be an integer from 1 to 65535; TCP probe skipped.')
            continue
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=timeout):
                report('PASS', key + ' accepts a local TCP connection.')
        except OSError:
            report('FAIL', key + ' does not accept a local TCP connection.')
    report('WARN', 'TCP reachability is not authentication or security validation. No data/persistence tests run.')
    return results


def positive_timeout(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError('timeout must be a finite positive number')
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=positive_timeout, default=2,
                        help='seconds per local TCP connection (default: 2); CLI probes have a fixed 15-second limit')
    args = parser.parse_args()
    rows = check_environment(Path(__file__).resolve().parents[1], args.timeout)
    for status, message in rows:
        print(f'{status}: {message}')
    failed = sum(status == 'FAIL' for status, _ in rows)
    print(f'Result: {failed} failed check(s). No service or data changes performed.')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
