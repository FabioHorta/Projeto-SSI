"""AT-08/AT-12/T15: live dual checkpoint publication (hosted Supabase + MinIO Object Lock) and monitoring.

    PYTHONPATH=backend .venv/Scripts/python.exe infra/e2e-dual-checkpoint.py

Uses the running file demo (audit database, MinIO `audit-anchor`) and the three production Supabase identities
in secrets/supabase/ (uploader, confirm, verifier; chain `ssi-audit`). Prints statuses only, never tokens or bodies.
Tamper cases run on in-memory copies of the audit rows: the live database is read-only here.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parent.parent
SUPA = ROOT / "secrets" / "supabase"
DEMO = ROOT / "secrets" / "file-demo"
WORK = ROOT / "secrets" / "audit-checkpoint"
CHAIN = "ssi-audit"
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


perms = load("verify_permissions", ROOT / "security/supabase/verify_permissions.py")
from app.audit_checkpoints import CheckpointUnavailable, ObjectLockCheckpointStore, SupabaseCheckpointStore  # noqa: E402
from app.audit_verify import create_checkpoint, verify_chain  # noqa: E402
from app.checkpoint_jobs import CheckpointMonitor, CheckpointState, DualCheckpointStore  # noqa: E402
from app.models import AuditLog  # noqa: E402
from app.storage import create_s3_client  # noqa: E402

config = dict(line.split("=", 1) for line in (SUPA / "config.env").read_text().splitlines() if "=" in line)
creds = json.loads((DEMO / "credentials.json").read_text())
db_env = dict(line.split("=", 1) for line in (DEMO / "db.env").read_text().splitlines() if "=" in line)
WORK.mkdir(exist_ok=True)
signing, public = WORK / "signing.pem", WORK / "public.pem"
if not signing.exists():
    key = ec.generate_private_key(ec.SECP256R1())
    signing.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
private_key = serialization.load_pem_private_key(signing.read_bytes(), password=None)
database_url = (f"postgresql+psycopg://{db_env['POSTGRES_USER']}:{db_env['POSTGRES_PASSWORD']}"
                f"@127.0.0.1:15432/{db_env['POSTGRES_DB']}")
ca = str(DEMO / "tls" / "ca.pem")
base = {
    **os.environ, "PYTHONPATH": str(ROOT / "backend"), "AUDIT_CHAIN_ID": CHAIN, "AUDIT_DATABASE_URL": database_url,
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
    "AUDIT_SIGNING_KEY_FILE": str(signing), "AUDIT_PUBLIC_KEY_FILE": str(public),
    "AUDIT_PUBLISHER_STATE": str(WORK / "publisher.sqlite3"),
}
base.pop("AUDIT_ALERT_WEBHOOK_FILE", None)  # no Discord messages from this run


def job(mode):
    state = WORK / f"{mode}.sqlite3"
    (WORK / mode).mkdir(exist_ok=True)
    env = {**base, "AUDIT_JOB_STATE": str(WORK / mode / "state.sqlite3")}
    if mode == "publisher":
        env["AUDIT_JOB_STATE"] = str(state)
    result = subprocess.run([sys.executable, str(ROOT / "backend/scripts/run_audit_checkpoint_job.py"), mode, "--once"],
                            cwd=ROOT / "backend", env=env, capture_output=True, text=True, timeout=120)
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    return result.returncode, json.loads(lines[-1]) if lines else {"problem": result.stderr.strip()[-200:]}


def rows():
    with Session(create_engine(database_url)) as db:
        db.execute(text("SET TRANSACTION READ ONLY"))
        return list(db.scalars(select(AuditLog).order_by(AuditLog.id)))


# 1. Real publisher CLI: two consecutive checkpoints in both destinations.
code1, first = job("publisher")
ok(f"publisher writes and confirms checkpoint in Supabase and MinIO (sequence {first.get('sequence')}, "
   f"last_id {first.get('last_id')})", code1 == 0 and first.get("ok") is True)
if not first.get("ok"):
    print("problem:", first.get("problem"))
code2, second = job("publisher")
ok(f"publisher extends to the next sequence ({second.get('sequence')})",
   code2 == 0 and second.get("sequence") == first.get("sequence", -2) + 1)

# 2. Independent monitor CLI (its own verifier identities in both stores).
code, monitor = job("monitor")
ok("independent monitor verifies the latest dual checkpoint", code == 0 and monitor.get("ok") is True)
if not monitor.get("ok"):
    print("problem:", monitor.get("problem"))

publisher_state = CheckpointState(base["AUDIT_PUBLISHER_STATE"], read_only=True).load()
name, document = publisher_state["last_object"], publisher_state["last_document"]
supabase_options = {"project_url": config["AUDIT_SUPABASE_URL"], "bucket": config["AUDIT_SUPABASE_BUCKET"],
                    "publishable_key": config["AUDIT_SUPABASE_PUBLISHABLE_KEY"]}


def token(role):
    return (SUPA / f"{role}.token").read_text().strip()


verifier_supabase = SupabaseCheckpointStore(**supabase_options, key_provider=lambda: token("verifier"))
verifier_minio = ObjectLockCheckpointStore(client=create_s3_client(
    endpoint=base["AUDIT_MINIO_ENDPOINT"], access_key="cloud_audit_verifier",
    secret_key=creds["minio_anchor_verifier"], ca_bundle=ca), bucket="audit-anchor", retention_days=1)
ok("Supabase and MinIO hold byte-identical checkpoint bytes",
   verifier_supabase.read(name) == verifier_minio.read(name) == document)

# 3. Supabase permissions with the production identities (AT-08, SR-08).
opener = build_opener(ProxyHandler({}), perms.NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
origin, bucket, apikey = config["AUDIT_SUPABASE_URL"], config["AUDIT_SUPABASE_BUCKET"], config["AUDIT_SUPABASE_PUBLISHABLE_KEY"]
target = f"{origin}/storage/v1/object/{bucket}/{name}"
forged = document.replace(b'"sequence"', b'"sequence" ', 1)
for label, method, role, body, upsert in (
        ("uploader overwrite (upsert) of an existing checkpoint", "POST", "uploader", forged, "true"),
        ("uploader update (PUT) of an existing checkpoint", "PUT", "uploader", forged, "false"),
        ("uploader delete of an existing checkpoint", "DELETE", "uploader", b"{}", "false"),
        ("confirm identity insert of a new object", "POST", "confirm", forged, "false"),
        ("verifier identity insert of a new object", "POST", "verifier", forged, "false")):
    url = target if role == "uploader" else f"{origin}/storage/v1/object/{bucket}/{CHAIN}/999999999999-{'0' * 64}.json"
    response = perms.request(opener, method, url, apikey, token(role), body, upsert)
    ok(f"Supabase denies {label} (HTTP {response[0]})", perms.denial(response, conflict=True))
response = perms.request(opener, "DELETE", f"{origin}/storage/v1/object/{bucket}", apikey, token("uploader"),
                         json.dumps({"prefixes": [name]}).encode())
ok(f"Supabase bulk delete by the uploader removes nothing (HTTP {response[0]})",
   perms.denial(response) or (response[0] == 200 and json.loads(response[1]) == []))
ok("checkpoint bytes unchanged after the denied writes", verifier_supabase.read(name) == document)

# 4. Monitor decisions against the live stores, with tampered copies of the audit rows (AT-08, AT-12).
store = DualCheckpointStore(writers=(), readers=(verifier_supabase, verifier_minio))
live = rows()


def monitor_problem(state_rows, *, source=None, reference=None):
    scratch = WORK / "tamper.sqlite3"
    scratch.unlink(missing_ok=True)
    state = CheckpointState(str(scratch))
    if reference:
        state.remember(*reference)
    try:
        CheckpointMonitor(state, store, private_key.public_key(), CHAIN).check(source or publisher_state, state_rows)
        return None
    except CheckpointUnavailable as error:
        return str(error)
    finally:
        scratch.unlink(missing_ok=True)


ok("control: the live rows verify against the dual checkpoint", monitor_problem(live) is None)
middle = len(live) // 2
edited = copy.deepcopy(live)
edited[middle].action = edited[middle].action + ".edited"
for label, state_rows in (("an edited anchored record", edited),
                          ("a missing middle record", live[:middle] + live[middle + 1:]),
                          ("reordered records", live[:middle - 1] + [live[middle], live[middle - 1]] + live[middle + 1:]),
                          ("a truncated anchored tail", live[:middle])):
    problem = monitor_problem(state_rows)
    ok(f"monitor reports {label}: {problem}", problem is not None)

first_name = [n for n in verifier_supabase.list_sequence(CHAIN, first["sequence"])][0]
first_document = store.read(first_name)
problem = monitor_problem(live, source={"last_document": first_document, "last_object": first_name},
                          reference=(document, name))
ok(f"AT-12 replay of the older checkpoint after the newer one was observed is refused: {problem}", problem is not None)
other_key = ec.generate_private_key(ec.SECP256R1())
fake = create_checkpoint(verify_chain(live), chain_id=CHAIN, sequence=second["sequence"], private_key=other_key)
problem = monitor_problem(live, source={"last_document": fake, "last_object": name})
ok(f"a checkpoint from another signer is refused: {problem}", problem is not None)
problem = monitor_problem(live, source={"last_document": document,
                                        "last_object": f"{CHAIN}/{second['sequence'] + 50:012d}-{'0' * 64}.json"})
ok(f"an absent checkpoint is reported, not certified: {problem}", problem is not None)
print(f"\nDUAL CHECKPOINT RESULT: {sum(checks)}/{len(checks)} checks passed")
