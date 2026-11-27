"""Serve only an isolated hello-world directory through the official ngrok CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / '.tools/ngrok-demo'
STATE = WORK / 'state.json'
STOP = WORK / 'stop'
CONTENT = b'hello world\n'


def redact(value, token):
    """Remove the exact authtoken from captured agent output before logging."""
    return value.replace(token, '[REDACTED]') if token else value


def public_directory():
    """Create an isolated temporary directory containing only the hello-world page."""
    target = Path(tempfile.mkdtemp(prefix='ssi-ngrok-public-')).resolve()
    with (target / 'index.html').open('xb') as stream:
        stream.write(CONTENT)
    return target


def token():
    """Read and validate the local ngrok authtoken without printing it."""
    values = {}
    for line in (ROOT / '.env.ngrok').read_text(encoding='utf-8-sig').splitlines():
        if line.strip() and not line.lstrip().startswith('#'):
            key, _, value = line.partition('=')
            values[key.strip()] = value.strip().strip('\"').strip("'")
    value = values.get('NGROK_AUTHTOKEN', '')
    if not value or not value.isascii() or any(ord(char) <= 32 for char in value):
        raise RuntimeError('Configure a valid token locally in .env.ngrok; never send it to chat.')
    return value


def state():
    """Load the owned helper state without guessing a healthy worker."""
    try:
        return json.loads(STATE.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save(value):
    """Atomically replace the owned helper state file."""
    temporary = WORK / 'state.next'
    temporary.write_text(json.dumps(value), encoding='utf-8')
    os.replace(temporary, STATE)


def verify(url):
    """Require the public URL to return the exact isolated hello-world bytes."""
    request = Request(url, headers={'ngrok-skip-browser-warning': 'true', 'User-Agent': 'SSI-demo-check'})
    with build_opener(ProxyHandler({})).open(request, timeout=10) as response:
        body = response.read(4096)
        if response.status != 200 or body != CONTENT:
            raise RuntimeError('Public response does not match the isolated hello-world content.')
    return 200


def serve():
    """Own the ngrok child process, redact its output and terminate it when signalled."""
    secret = token()
    executable = shutil.which('ngrok')
    if not executable:
        raise RuntimeError('Official ngrok CLI not found.')
    directory = public_directory()
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        inspection_port = probe.getsockname()[1]
    configuration = WORK / 'agent.yml'
    configuration.write_text('version: 3\nagent:\n  web_addr: "127.0.0.1:' + str(inspection_port) + '"\n')
    environment = os.environ.copy()
    environment['NGROK_AUTHTOKEN'] = secret
    args = [executable, 'http', directory.as_uri(), '--config', str(configuration),
            '--log', 'stdout', '--log-format', 'json']
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', env=environment,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
    status = {'running': True, 'worker_pid': os.getpid(), 'agent_pid': process.pid,
              'public_directory': str(directory), 'expected_sha256': hashlib.sha256(CONTENT).hexdigest(),
              'inspection_port': inspection_port, 'public_url': None, 'heartbeat': time.time()}
    save(status)
    events = queue.Queue()
    def reader():
        for line in process.stdout:
            events.put(redact(line, secret))
    threading.Thread(target=reader, daemon=True).start()
    try:
        with (WORK / 'agent.log').open('a', encoding='utf-8') as log:
            while not STOP.exists() and process.poll() is None:
                try:
                    line = events.get(timeout=0.5)
                    log.write(line)
                    log.flush()
                    try:
                        event = json.loads(line)
                        url = event.get('url')
                        if isinstance(url, str) and url.startswith('https://'):
                            status['public_url'] = url
                    except json.JSONDecodeError:
                        pass
                except queue.Empty:
                    pass
                if not status['public_url']:
                    try:
                        opener = build_opener(ProxyHandler({}))
                        with opener.open(f'http://127.0.0.1:{inspection_port}/api/tunnels', timeout=1) as result:
                            tunnels = json.load(result)['tunnels']
                        status['public_url'] = next((item['public_url'] for item in tunnels
                            if item.get('public_url', '').startswith('https://')), None)
                    except Exception:
                        pass
                status['heartbeat'] = time.time()
                save(status)
            while not events.empty():
                log.write(events.get_nowait())
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        status['running'] = False
        status['heartbeat'] = time.time()
        save(status)


def main():
    """Start, inspect or stop only the isolated demo worker; never proxy project services."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['start', 'serve', 'status', 'stop'])
    action = parser.parse_args().action
    WORK.mkdir(parents=True, exist_ok=True)
    if action == 'serve':
        serve()
        return
    if action == 'stop':
        STOP.touch()
        for _ in range(20):
            if not state().get('running'):
                print('Ngrok demo stopped.')
                return
            time.sleep(0.5)
        raise RuntimeError('Stop requested but shutdown is not yet confirmed.')
    current = state()
    if action == 'start':
        token()  # Validate without printing or forwarding it in worker arguments.
        if current.get('running'):
            if time.time() - current.get('heartbeat', 0) >= 10:
                raise RuntimeError('Stale worker state; inspect/stop it before starting another endpoint.')
        else:
            if not shutil.which('ngrok'):
                raise RuntimeError('Install the official ngrok CLI first.')
            STOP.unlink(missing_ok=True)
            STATE.unlink(missing_ok=True)
            flags = (subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == 'nt' else 0
            subprocess.Popen([sys.executable, str(Path(__file__).resolve()), 'serve'], cwd=ROOT,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=flags, start_new_session=os.name != 'nt', close_fds=True)
            for _ in range(50):
                time.sleep(0.5)
                current = state()
                if current.get('public_url') or (current and not current.get('running')):
                    break
    current = state()
    if current.get('running') and current.get('public_url'):
        status = verify(current['public_url'])
        print(json.dumps({'public_url': current['public_url'], 'http_status': status,
                          'content': 'hello world', 'application_demo': False}))
    else:
        raise RuntimeError('Endpoint is not ready; inspect the redacted .tools/ngrok-demo/agent.log.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED: ' + (str(error) if isinstance(error, RuntimeError) else type(error).__name__) +
              ' (credentials withheld).', file=sys.stderr)
        sys.exit(1)
