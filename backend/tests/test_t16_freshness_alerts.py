"""T16: baseline freshness alerts at their configured thresholds, with a controlled clock.

Orphan deletion intent after 300 s, stale checkpoint after 180 s, absent monitor after 90 s
(the `--healthcheck` exit code a container orchestrator uses as the alert).
"""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.audit_checkpoints import CheckpointUnavailable
from app.checkpoint_jobs import CheckpointMonitor, CheckpointPublisher, CheckpointState
from test_audit_verify import build_chain
from test_checkpoint_jobs import Store, rehash

BACKEND = Path(__file__).resolve().parents[1]


def published(tmp_path, actions, *, intent_age=None):
    tmp_path.mkdir(exist_ok=True)
    key, store = ec.generate_private_key(ec.SECP256R1()), Store()
    now = datetime.now(timezone.utc)
    rows = build_chain(actions)
    if intent_age is not None:
        resource = rows[0].resource_id  # intent and completion refer to the same file
        rows = rehash([replace(row, resource_id=resource, event_timestamp=now - timedelta(seconds=intent_age))
                       for row in rows])
    publisher = CheckpointPublisher(CheckpointState(tmp_path / 'publisher.sqlite3'), store, key, 'audit-main')
    publisher.step(rows)
    state = publisher.state.load()
    created = datetime.fromisoformat(json.loads(state['last_document'])['checkpoint']['created_at'])
    monitor = CheckpointMonitor(CheckpointState(tmp_path / 'monitor.sqlite3'), store, key.public_key(),
                                'audit-main', max_age_seconds=180, orphan_seconds=300)
    return monitor, state, rows, created


def test_stale_checkpoint_alert_fires_only_after_180_seconds(tmp_path):
    monitor, state, rows, created = published(tmp_path, ['file.upload'])
    assert monitor.check(state, rows, now=created + timedelta(seconds=179))['ok']
    with pytest.raises(CheckpointUnavailable, match='stale'):
        monitor.check(state, rows, now=created + timedelta(seconds=181))


def test_orphan_deletion_intent_alert_fires_only_after_300_seconds(tmp_path):
    monitor, state, rows, created = published(tmp_path, ['file.delete.intent'], intent_age=0)
    intent_at = rows[0].event_timestamp
    assert monitor.check(state, rows, now=max(created, intent_at + timedelta(seconds=150)))['ok']
    old_monitor, old_state, old_rows, old_created = published(tmp_path / 'old', ['file.delete.intent'], intent_age=301)
    with pytest.raises(CheckpointUnavailable, match='unmatched'):
        old_monitor.check(old_state, old_rows, now=old_created)


def test_completed_deletion_clears_the_orphan_alert(tmp_path):
    monitor, state, rows, created = published(
        tmp_path, ['file.delete.intent', 'file.delete.completed'], intent_age=400)
    assert monitor.check(state, rows, now=created)['ok']


def run_healthcheck(tmp_path, status):
    (tmp_path / 'state.sqlite3').touch()
    if status is not None:
        (tmp_path / 'health.json').write_text(json.dumps(status))
    env = os.environ | {'AUDIT_JOB_STATE': str(tmp_path / 'state.sqlite3'),
                        'PYTHONPATH': str(BACKEND)}
    return subprocess.run([sys.executable, str(BACKEND / 'scripts' / 'run_audit_checkpoint_job.py'),
                           'monitor', '--healthcheck'], env=env, capture_output=True, timeout=60).returncode


@pytest.mark.parametrize('age, ok, expected', [
    (30, True, 0),     # recent healthy heartbeat
    (91, True, 1),     # monitor stopped: heartbeat older than 90 s
    (30, False, 1),    # monitor running but reporting a problem
])
def test_absent_or_failing_monitor_raises_the_healthcheck_alert(tmp_path, age, ok, expected):
    checked = (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()
    assert run_healthcheck(tmp_path, {'ok': ok, 'checked_at': checked}) == expected


def test_missing_heartbeat_file_raises_the_healthcheck_alert(tmp_path):
    assert run_healthcheck(tmp_path, None) == 1


def load_job():
    import importlib.util
    spec = importlib.util.spec_from_file_location('checkpoint_job', BACKEND / 'scripts' / 'run_audit_checkpoint_job.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Response:
    status = 204
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False


def test_alert_is_sent_only_when_the_health_state_changes(tmp_path, monkeypatch):
    job = load_job()
    hook = tmp_path / 'webhook.txt'
    hook.write_text('https://alerts.invalid/hook')
    monkeypatch.setenv('AUDIT_ALERT_WEBHOOK_FILE', str(hook))
    sent = []
    monkeypatch.setattr(job.urllib.request, 'urlopen',
                        lambda request, timeout: sent.append(json.loads(request.data)['content']) or Response())
    failing = {'ok': False, 'problem': 'Checkpoint is stale.', 'mode': 'monitor', 'checked_at': 'T1'}
    assert job.send_alert(failing, previous=True) == 'sent'
    assert job.send_alert(failing, previous=False) is None          # still failing: no repeat
    assert job.send_alert({**failing, 'ok': True}, previous=False) == 'sent'
    assert 'ALERT' in sent[0] and 'stale' in sent[0] and 'RECOVERED' in sent[1] and len(sent) == 2


def test_alert_delivery_failure_never_stops_monitoring(tmp_path, monkeypatch):
    job = load_job()
    hook = tmp_path / 'webhook.txt'
    hook.write_text('https://alerts.invalid/hook')
    monkeypatch.setenv('AUDIT_ALERT_WEBHOOK_FILE', str(hook))
    monkeypatch.setattr(job.urllib.request, 'urlopen', lambda *a, **k: (_ for _ in ()).throw(OSError('down')))
    status = {'ok': False, 'problem': 'x', 'mode': 'monitor', 'checked_at': 'T1'}
    assert job.send_alert(status, previous=True) == 'OSError'
    hook.write_text('http://plain.invalid/hook')
    assert job.send_alert(status, previous=True) == 'invalid-webhook'
