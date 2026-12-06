"""T17: a Supabase administrator deleted a published checkpoint; detection and restoration from MinIO Object Lock.

    PYTHONPATH=backend .venv/Scripts/python.exe infra/t17-admin-delete.py

Run after the administrator removed an object from audit-checkpoints/ssi-audit/ in the dashboard. Prints statuses
only. The restore re-inserts the exact bytes kept under Object Lock with the insert-only uploader identity.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

from app.audit_checkpoints import (CheckpointAlreadyStored, CheckpointUnavailable, ObjectLockCheckpointStore,
                                   SupabaseCheckpointStore)
from app.storage import create_s3_client

ROOT = Path(__file__).resolve().parent.parent
SUPA, DEMO, WORK = ROOT / "secrets/supabase", ROOT / "secrets/file-demo", ROOT / "secrets/audit-checkpoint"
JOB = ROOT / "backend/scripts/run_audit_checkpoint_job.py"
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


config = dict(line.split("=", 1) for line in (SUPA / "config.env").read_text().splitlines() if "=" in line)
creds = json.loads((DEMO / "credentials.json").read_text())
db = dict(line.split("=", 1) for line in (DEMO / "db.env").read_text().splitlines() if "=" in line)
ca = str(DEMO / "tls/ca.pem")
options = {"project_url": config["AUDIT_SUPABASE_URL"], "bucket": config["AUDIT_SUPABASE_BUCKET"],
           "publishable_key": config["AUDIT_SUPABASE_PUBLISHABLE_KEY"]}
verifier = SupabaseCheckpointStore(**options, key_provider=lambda: (SUPA / "verifier.token").read_text().strip())
uploader = SupabaseCheckpointStore(**options, key_provider=lambda: (SUPA / "uploader.token").read_text().strip())
minio = ObjectLockCheckpointStore(client=create_s3_client(
    endpoint="https://localhost:19090", access_key="cloud_audit_verifier",
    secret_key=creds["minio_anchor_verifier"], ca_bundle=ca), bucket="audit-anchor", retention_days=1)
env = {
    **os.environ, "PYTHONPATH": str(ROOT / "backend"), "AUDIT_CHAIN_ID": "ssi-audit",
    "AUDIT_DATABASE_URL": f"postgresql+psycopg://{db['POSTGRES_USER']}:{db['POSTGRES_PASSWORD']}@127.0.0.1:15432/{db['POSTGRES_DB']}",
    "AUDIT_MINIO_ENDPOINT": "https://localhost:19090", "AUDIT_MINIO_BUCKET": "audit-anchor", "AUDIT_MINIO_CA_FILE": ca,
    "AUDIT_MINIO_WRITE_ACCESS_KEY": "cloud_audit_anchor", "AUDIT_MINIO_WRITE_SECRET_KEY": creds["minio_anchor"],
    "AUDIT_MINIO_CONFIRM_READ_ACCESS_KEY": "cloud_audit_confirm",
    "AUDIT_MINIO_CONFIRM_READ_SECRET_KEY": creds["minio_anchor_confirm"],
    "AUDIT_MINIO_READ_ACCESS_KEY": "cloud_audit_verifier", "AUDIT_MINIO_READ_SECRET_KEY": creds["minio_anchor_verifier"],
    "AUDIT_SUPABASE_URL": config["AUDIT_SUPABASE_URL"], "AUDIT_SUPABASE_BUCKET": config["AUDIT_SUPABASE_BUCKET"],
    "AUDIT_SUPABASE_PUBLISHABLE_KEY": config["AUDIT_SUPABASE_PUBLISHABLE_KEY"],
    "AUDIT_SUPABASE_UPLOADER_TOKEN_FILE": str(SUPA / "uploader.token"),
    "AUDIT_SUPABASE_CONFIRM_TOKEN_FILE": str(SUPA / "confirm.token"),
    "AUDIT_SUPABASE_VERIFIER_TOKEN_FILE": str(SUPA / "verifier.token"),
    "AUDIT_SIGNING_KEY_FILE": str(WORK / "signing.pem"), "AUDIT_PUBLIC_KEY_FILE": str(WORK / "public.pem"),
    "AUDIT_PUBLISHER_STATE": str(WORK / "publisher.sqlite3"),
}
env.pop("AUDIT_ALERT_WEBHOOK_FILE", None)
STATE = {"publisher": WORK / "publisher.sqlite3", "monitor": WORK / "monitor" / "state.sqlite3"}


def job(mode):
    result = subprocess.run([sys.executable, str(JOB), mode, "--once"], cwd=ROOT / "backend", capture_output=True,
                            text=True, timeout=120, env={**env, "AUDIT_JOB_STATE": str(STATE[mode])})
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    return result.returncode, json.loads(lines[-1]) if lines else {"problem": "no status"}


missing, sequence = [], 0
while True:
    names = minio.list_sequence("ssi-audit", sequence)
    if not names:
        break
    if not verifier.list_sequence("ssi-audit", sequence):
        missing.append((sequence, names[0]))
    sequence += 1
print(f"MinIO holds sequences 0..{sequence - 1}; missing from Supabase: {[s for s, _ in missing]}")
ok("the administrator's deletion is visible: a checkpoint exists in MinIO but not in Supabase", len(missing) == 1)

code, monitor = job("monitor")
ok(f"monitor reports the deleted checkpoint and does not certify integrity: {monitor.get('problem')}",
   code == 1 and monitor.get("ok") is False)
code, publisher = job("publisher")
ok(f"publisher refuses to continue over the missing anchor: {publisher.get('problem')}",
   code == 1 and publisher.get("ok") is False)
try:
    minio.client.delete_object(Bucket="audit-anchor", Key=missing[0][1])
    minio_deleted = True
except Exception:
    minio_deleted = False
ok("the MinIO copy cannot be deleted by its reader identity (Object Lock and read-only)", not minio_deleted)

for seq, name in missing:
    document = minio.read(name)
    try:
        restored = uploader.put("ssi-audit", seq, document)
    except CheckpointAlreadyStored:
        restored = name
    ok(f"sequence {seq} restored from the locked MinIO copy with identical bytes and name",
       restored == name and verifier.read(name) == document)
code, publisher = job("publisher")
ok(f"after the restore the publisher continues (sequence {publisher.get('sequence')})",
   code == 0 and publisher.get("ok") is True)
code, monitor = job("monitor")  # after a fresh publication: the restored one is older than the 180 s limit
ok("after the restore the monitor verifies the dual checkpoint again", code == 0 and monitor.get("ok") is True)
print(f"\nT17 RESULT: {sum(checks)}/{len(checks)} checks passed")
