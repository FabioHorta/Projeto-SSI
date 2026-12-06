"""SR-10/T16: publisher and monitor as long-running scheduled jobs (30 s cycle) against hosted Supabase + MinIO.

    PYTHONPATH=backend .venv/Scripts/python.exe infra/e2e-checkpoint-schedule.py

Renews the Supabase uploader/confirm sessions from their password files (the jobs re-read token files on every
request), runs both jobs in loop mode, checks their healthchecks, stops the publisher until the monitor raises a
freshness alert (sent to the team's Discord), restarts it and waits for the recovery message. Prints statuses only.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
SUPA, DEMO, WORK = ROOT / "secrets/supabase", ROOT / "secrets/file-demo", ROOT / "secrets/audit-checkpoint"
JOB = ROOT / "backend/scripts/run_audit_checkpoint_job.py"
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(time.strftime("%H:%M:%S ") + ("PASS " if condition else "FAIL ") + label, flush=True)


config = dict(line.split("=", 1) for line in (SUPA / "config.env").read_text().splitlines() if "=" in line)
creds = json.loads((DEMO / "credentials.json").read_text())
db = dict(line.split("=", 1) for line in (DEMO / "db.env").read_text().splitlines() if "=" in line)


def renew(role, email):
    """Atomically replace a token file from the role's password file; never prints either."""
    request = urllib.request.Request(
        config["AUDIT_SUPABASE_URL"] + "/auth/v1/token?grant_type=password", method="POST",
        data=json.dumps({"email": email, "password": (SUPA / f"{role}.password").read_text().strip()}).encode(),
        headers={"apikey": config["AUDIT_SUPABASE_PUBLISHABLE_KEY"], "Content-Type": "application/json"})
    token = json.load(urllib.request.urlopen(request, timeout=15))["access_token"]
    temporary = SUPA / f"{role}.token.tmp"
    temporary.write_text(token)
    os.replace(temporary, SUPA / f"{role}.token")


if (SUPA / "uploader.password").exists() and (SUPA / "confirm.password").exists():
    renew("uploader", config["AUDIT_SUPABASE_UPLOADER_EMAIL"])
    renew("confirm", config["AUDIT_SUPABASE_CONFIRM_EMAIL"])
    print("uploader and confirm sessions renewed from their password files", flush=True)
else:
    print("no password files: using the current short-lived token files", flush=True)

ca = str(DEMO / "tls/ca.pem")
base = {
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
    "AUDIT_ALERT_WEBHOOK_FILE": str(ROOT / "secrets/alerts/discord-webhook.txt"),
}
STATE = {"publisher": WORK / "publisher.sqlite3", "monitor": WORK / "monitor" / "state.sqlite3"}
HEALTH = {mode: path.with_name("health.json") for mode, path in STATE.items()}


def start(mode):
    log = open(WORK / f"{mode}-loop.log", "a")
    return subprocess.Popen([sys.executable, str(JOB), mode], cwd=ROOT / "backend", stdout=log,
                            stderr=subprocess.STDOUT, env={**base, "AUDIT_JOB_STATE": str(STATE[mode])})


def health(mode):
    try:
        return json.loads(HEALTH[mode].read_text())
    except (OSError, ValueError):
        return {}


def healthcheck(mode):
    return subprocess.run([sys.executable, str(JOB), mode, "--healthcheck"], cwd=ROOT / "backend",
                          env={**base, "AUDIT_JOB_STATE": str(STATE[mode])}, capture_output=True).returncode


def wait_for(label, predicate, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(5)
    return False


before = health("publisher").get("sequence", -1)
publisher, monitor = start("publisher"), start("monitor")
try:
    time.sleep(100)
    published = health("publisher")
    ok(f"publisher loop published on schedule (sequence {before} -> {published.get('sequence')} in 100 s)",
       published.get("ok") and published.get("sequence", -1) >= before + 3)
    ok("monitor loop reports the dual checkpoint fresh and valid", health("monitor").get("ok") is True)
    ok("both healthchecks pass while the jobs run", healthcheck("publisher") == 0 and healthcheck("monitor") == 0)

    publisher.terminate()
    publisher.wait(30)
    print(time.strftime("%H:%M:%S ") + "publisher stopped; waiting for the monitor freshness limit (180 s)", flush=True)
    stale = wait_for("monitor stale", lambda: health("monitor").get("ok") is False, 300)
    alert = health("monitor")
    ok(f"monitor raises an alert when checkpoints stop: {alert.get('problem')}", stale)
    ok(f"the alert was delivered to Discord ({alert.get('alert_delivery')})", alert.get("alert_delivery") == "sent")
    ok("publisher healthcheck fails once its health file is older than 90 s", healthcheck("publisher") == 1)

    publisher = start("publisher")
    recovered = wait_for("monitor recovered", lambda: health("monitor").get("ok") is True, 150)
    back = health("monitor")
    ok("after the publisher restarts the monitor recovers", recovered)
    ok(f"the recovery message was delivered to Discord ({back.get('alert_delivery')})",
       back.get("alert_delivery") == "sent")
finally:
    for process in (publisher, monitor):
        process.terminate()
print(f"\nSCHEDULE RESULT: {sum(checks)}/{len(checks)} checks passed")
