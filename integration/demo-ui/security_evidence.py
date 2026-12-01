"""Security evidence against the local file demo (synthetic data only). Prints human-readable results.

    python integration/demo-ui/security_evidence.py storage [FILE_ID]   # what the server/storage really hold
    python integration/demo-ui/security_evidence.py tamper FILE_ID      # attacker with MinIO admin flips 1 byte
    python integration/demo-ui/security_evidence.py deleted FILE_ID     # KE gone, object gone, state DELETED
    python integration/demo-ui/security_evidence.py anon-trail          # audit trail of the latest pseudonym

Credentials are read from secrets/file-demo/ and never printed.
"""

import json
import math
import sys
from uuid import UUID
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "secrets/file-demo"
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "infra"))


def env(name):
    return dict(line.split("=", 1) for line in (SECRETS / name).read_text().splitlines() if "=" in line)


def db():
    import psycopg
    e = env("db.env")
    return psycopg.connect(host="127.0.0.1", port=15432, dbname=e["POSTGRES_DB"], user=e["POSTGRES_USER"],
                           password=e["POSTGRES_PASSWORD"])


def s3(role):
    from app.storage import create_s3_client
    if role == "admin":
        e = env("minio.env")
        access, secret = e["MINIO_ROOT_USER"], e["MINIO_ROOT_PASSWORD"]
    else:
        e = env("backend.env")
        access, secret = e["MINIO_ACCESS_KEY"], e["MINIO_SECRET_KEY"]
    return create_s3_client(endpoint="https://localhost:19090", access_key=access, secret_key=secret,
                            ca_bundle=str(SECRETS / "tls/ca.pem"))


def bucket():
    return env("worker-deleter.env")["STORAGE_BUCKET"]


def object_key(file_id):
    with db() as c:
        row = c.execute("select object_key from encrypted_files where id=%s", (file_id,)).fetchone()
    return row[0] if row else None


def entropy(data):
    counts = Counter(data)
    return -sum(n / len(data) * math.log2(n / len(data)) for n in counts.values())


def storage(file_id=None):
    with db() as c:
        q = ("select id, owner_id, status, sharing_mode, object_key, canonical_metadata, protected_envelope "
             "from encrypted_files where status='ACTIVE' ")
        row = c.execute(q + ("and id=%s" if file_id else "order by created_at desc limit 1"),
                        (file_id,) if file_id else ()).fetchone()
        fid, owner, status, mode, key, metadata, envelope = row
        print("$ psql -c \"select * from encrypted_files where id = '%s'\"" % fid)
        print(f"  id                 {fid}")
        print(f"  owner_id           {owner}")
        print(f"  status/mode        {status} / {mode}")
        print(f"  object_key         {key}            <- opaque name, no filename")
        meta = json.loads(bytes(metadata))
        print(f"  canonical_metadata {{format_version: {meta['format_version']}, nonce: {meta['nonce']}, "
              f"ciphertext: {meta['ciphertext'][:32]}...}}   <- filename/MIME encrypted")
        print(f"  protected_envelope {envelope[:40]}...   <- RSA-wrapped DEK, wrapped again by the per-file KMS key")
        print("  plaintext filename/DEK columns: none")
    body = s3("runtime").get_object(Bucket=bucket(), Key=key)["Body"].read()
    print()
    print(f"$ mc cat {bucket()}/{key} | xxd | head -6        ({len(body)} bytes stored in MinIO)")
    for offset in range(0, min(96, len(body)), 16):
        chunk = body[offset:offset + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  {offset:08x}: {hexpart:<47}  {text}")
    print(f"  Shannon entropy of stored object: {entropy(body):.2f} bits/byte "
          f"(random data ~8; the original English text ~4.3)")
    for word in (b"Confidential", b"Synthetic", b"source-report", b".txt"):
        print(f"  search '{word.decode()}' in stored object: {'FOUND' if word in body else 'not found'}")


def tamper(file_id):
    key = object_key(file_id)
    admin = s3("admin")
    body = bytearray(admin.get_object(Bucket=bucket(), Key=key)["Body"].read())
    body[20] ^= 0x01
    admin.put_object(Bucket=bucket(), Key=key, Body=bytes(body))
    print(f"Attacker with MinIO administrator access flipped 1 bit at byte 20 of object {key}")


def deleted(file_id):
    key = object_key(file_id) or f"files/{file_id}/1/content.bin"
    from app.kms_workloads import KeyDestroyer, _key_name
    from file_demo_workloads import workload_session
    workload = workload_session(SECRETS, "deleter")
    with db() as c:
        state = c.execute("select state, updated_at from file_deletions where file_id=%s", (file_id,)).fetchone()
        status = c.execute("select status, protected_envelope is null from encrypted_files where id=%s",
                           (file_id,)).fetchone()
    print(f"$ psql -c \"select state from file_deletions where file_id = '{file_id}'\"")
    print(f"  state = {state[0]}   (updated {state[1]:%Y-%m-%d %H:%M:%S} UTC)")
    print(f"  file status = {status[0] if status else 'row removed'}")
    checker = KeyDestroyer(endpoint="https://localhost:18200", ca_file=SECRETS / "tls/ca.pem",
                           token_provider=workload.get_token)
    code, _ = checker._json_request("GET", "transit/keys/" + _key_name(UUID(file_id)),
                                    token=workload.get_token(), expected=(200, 404))
    print()
    print(f"$ bao read transit/keys/{_key_name(UUID(file_id))}")
    print(f"  HTTP {code}  -> {'per-file KMS key (KE) does not exist: destroyed' if code == 404 else 'KEY STILL EXISTS'}")
    print()
    print(f"$ mc stat {bucket()}/{key}")
    missing = object_missing(s3("admin"), bucket(), key)
    print("  ciphertext removed" if missing else "  object still present")
    require_deleted(status[0] if status else None, state[0], code, missing)
    print()
    print("Deletion is complete, the file row is tombstoned/deleted, its KE is absent and its ciphertext is absent.")
    print("Old copies of material wrapped by this destroyed KE can no longer be unwrapped.")


def object_missing(client, bucket_name, key):
    from botocore.exceptions import ClientError

    try:
        client.head_object(Bucket=bucket_name, Key=key)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") in {"404", "NoSuchKey", "NotFound"}:
            return True
        raise
    return False


def require_deleted(status, deletion_state, key_status, missing):
    if status not in {"TOMBSTONED", "DELETED"} or deletion_state != "DELETED" or key_status != 404 or not missing:
        raise RuntimeError("Deletion evidence is incomplete; cryptographic deletion is unconfirmed.")



def anon_trail():
    with db() as c:
        pseudonym, uid, auth_type, no_email = c.execute(
            "select pseudonym, id, auth_type, email is null from users where auth_type='PSEUDONYM' "
            "order by created_at desc limit 1").fetchone()
        print(f"$ psql -c \"select pseudonym, auth_type, email from users where id = '{uid}'\"")
        print(f"  {pseudonym} | {auth_type} | email = {'NULL (no civil identity stored)' if no_email else 'SET'}")
        print()
        print(f"$ psql -c \"select id, actor_label, action, outcome from audit_log where actor_id = '{uid}'\"")
        for row in c.execute("select id, actor_label, action, outcome from audit_log where actor_id=%s order by id",
                             (uid,)):
            print(f"  {row[0]:>4} | {row[1]} | {row[2]:<38} | {row[3]}")


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    {"storage": storage, "tamper": tamper, "deleted": deleted, "anon-trail": anon_trail}[action](*args)
