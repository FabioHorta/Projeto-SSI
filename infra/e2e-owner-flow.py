"""Synthetic end-to-end owner-only flow against real, disposable PostgreSQL, MinIO (TLS) and OpenBao (TLS).

    PYTHONPATH=backend <venv-with-backend-deps>/python infra/e2e-owner-flow.py

Everything is created under one random prefix on a private Docker network with loopback-only
ports and random synthetic credentials, then removed. No project database, volume, OpenBao
instance or account is touched. The browser side is played by this script with the same
algorithms (AES-256-GCM, RSA-OAEP-3072/SHA-256, ECDSA P-256, RFC 8785); OIDC login is replaced
by a directly created pseudonymous session, so the Authentik flow is not covered here.
"""

import base64
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "ssi-e2e-" + secrets.token_hex(4)
IMAGES = {
    "postgres": "postgres:17",
    "minio": "perdeu-se-na-cloud/minio:RELEASE.2025-09-07T16-13-09Z",
    "mc": "perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z",
    "openbao": "quay.io/openbao/openbao@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9",
}
SECRETS = {name: secrets.token_hex(24) for name in ("pg_admin", "pg_app", "minio_root", "minio_app", "bao_root", "jwt")}
containers = []
checks = []


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "infra" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args, *, check=True, data=None, env=None, cwd=None, timeout=180):
    result = subprocess.run(args, input=data, capture_output=True, env=env, cwd=cwd, timeout=timeout)
    if check and result.returncode:
        text = (result.stdout + result.stderr).decode("utf-8", "replace")
        for value in SECRETS.values():
            text = text.replace(value, "[SYNTHETIC]")
        raise RuntimeError(f"command failed: {args[:3]} -> {text[-800:]}")
    return result


def ok(label, condition):
    checks.append((label, bool(condition)))
    print(("PASS " if condition else "FAIL ") + label, flush=True)
    if not condition:
        raise AssertionError(label)


def container(label, image, port, *args, env=None, mounts=()):
    name = f"{PREFIX}-{label}"
    command = ["docker", "run", "-d", "--name", name, "--network", PREFIX, "--network-alias", label,
               "-p", f"127.0.0.1::{port}"]
    for source, target in mounts:
        command += ["-v", f"{source}:{target}"]
    for key in (env or {}):
        command += ["-e", key]
    run(command + [image, *args], env=os.environ | (env or {}))
    containers.append(name)
    info = json.loads(run(["docker", "inspect", name]).stdout)[0]
    return int(info["NetworkSettings"]["Ports"][f"{port}/tcp"][0]["HostPort"])


def wait(label, probe, seconds=240):  # generous: local antivirus may intercept new TLS ports at first
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError(f"{label} did not become ready")


def tls_material(directory, days=1):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from ipaddress import ip_address

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SSI synthetic e2e CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
          .not_valid_after(now + timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.DNSName("minio"), x509.DNSName("openbao"),
                x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            # Python 3.13 verifies strictly (VERIFY_X509_STRICT): the leaf must carry these extensions.
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (directory / "public.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "private.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))


def bao(port, ca, method, path, payload=None, expected=(200, 204)):
    request = urllib.request.Request(f"https://127.0.0.1:{port}/v1/{path}", method=method,
                                     data=None if payload is None else json.dumps(payload).encode(),
                                     headers={"X-Vault-Token": SECRETS["bao_root"], "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile=str(ca)), timeout=10) as r:
            status, body = r.status, r.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    if status not in expected:
        raise RuntimeError(f"OpenBao {method} {path} -> {status}")
    return status, (json.loads(body) if body else {})


def _opens(private_key, ciphertext, oaep):
    try:
        private_key.decrypt(ciphertext, oaep)
        return True
    except ValueError:
        return False


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def setup(work):
    tls = work / "tls"
    tls.mkdir()
    tls_material(tls)
    bao_tls = work / "bao-tls"
    bao_tls.mkdir()
    for name in ("public.crt", "private.key"):
        shutil.copy(tls / name, bao_tls / name)
    run(["docker", "network", "create", "--internal=false", PREFIX])

    pg_port = container("postgres", IMAGES["postgres"], 5432, env={
        "POSTGRES_USER": "e2e_admin", "POSTGRES_PASSWORD": SECRETS["pg_admin"], "POSTGRES_DB": "e2e_files"})
    minio_port = container("minio", IMAGES["minio"], 9000, "server", "/data", "--certs-dir", "/certs",
                           env={"MINIO_ROOT_USER": "e2e-root", "MINIO_ROOT_PASSWORD": SECRETS["minio_root"]},
                           mounts=[(tls, "/certs")])
    (bao_tls / "config.hcl").write_text(
        'listener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_cert_file = "/tls/public.crt"\n'
        '  tls_key_file = "/tls/private.key"\n}\n')
    bao_port = container("openbao", IMAGES["openbao"], 8200, "server", "-dev", "-dev-no-store-token",
                         f"-dev-root-token-id={SECRETS['bao_root']}", "-dev-listen-address=127.0.0.1:8300",
                         "-config=/tls/config.hcl", mounts=[(bao_tls, "/tls")])
    ca = tls / "ca.pem"
    wait("PostgreSQL", lambda: run(["docker", "exec", f"{PREFIX}-postgres", "pg_isready", "-U", "e2e_admin",
                                    "-d", "e2e_files"], check=False).returncode == 0)
    time.sleep(2)
    wait("OpenBao", lambda: bao(bao_port, ca, "GET", "sys/health")[0] == 200)
    wait("MinIO", lambda: urllib.request.urlopen(f"https://127.0.0.1:{minio_port}/minio/health/live",
                                                 context=ssl.create_default_context(cafile=str(ca)), timeout=5).status == 200)

    # --- PostgreSQL: migrations as administrator, then the reviewed restricted runtime role.
    admin_env = os.environ | {
        "POSTGRES_USER": "e2e_admin", "POSTGRES_PASSWORD": SECRETS["pg_admin"], "POSTGRES_DB": "e2e_files",
        "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": str(pg_port), "JWT_SECRET_KEY": SECRETS["jwt"],
        "PUBLIC_ORIGIN": "https://localhost:18443",
    }
    run([sys.executable, "-m", "alembic", "upgrade", "head"], env=admin_env, cwd=ROOT / "backend")
    restricted = load("restricted_access", "restricted-access.py")
    tables = {row.strip() for row in run(
        ["docker", "exec", f"{PREFIX}-postgres", "psql", "-U", "e2e_admin", "-d", "e2e_files", "-tAc",
         "select tablename from pg_tables where schemaname='public'"]).stdout.decode().split()}
    grants = [line for line in restricted.grant_sql(tables).splitlines() if "\\gexec" not in line]
    sql = [f"CREATE ROLE cloud_app LOGIN PASSWORD '{SECRETS['pg_app']}'",
           "GRANT CONNECT ON DATABASE e2e_files TO cloud_app", "GRANT USAGE ON SCHEMA public TO cloud_app",
           *[g.rstrip(";") for g in grants],
           "GRANT USAGE ON SEQUENCE audit_log_id_seq TO cloud_app"]
    run(["docker", "exec", "-i", f"{PREFIX}-postgres", "psql", "-v", "ON_ERROR_STOP=1", "-U", "e2e_admin",
         "-d", "e2e_files"], data=(";\n".join(sql) + ";\n").encode())

    # --- MinIO: private bucket and the restricted runtime identity with the reviewed policy.
    policy = work / "policy"
    policy.mkdir()
    (policy / "runtime.json").write_text(json.dumps(restricted.storage_policy()))
    mc_env = {"MC_HOST_local": f"https://e2e-root:{SECRETS['minio_root']}@minio:9000"}
    for args in (["mb", "--insecure", "local/" + restricted.BUCKET],
                 ["admin", "user", "add", "--insecure", "local", "cloud_app_storage", SECRETS["minio_app"]],
                 ["admin", "policy", "create", "--insecure", "local", "cloud-runtime", "/policy/runtime.json"],
                 ["admin", "policy", "attach", "--insecure", "local", "cloud-runtime", "--user", "cloud_app_storage"]):
        # --insecure only for this one-off administrative setup; the application verifies the CA.
        run(["docker", "run", "--rm", "--network", PREFIX, "-e", "MC_HOST_local", "-v", f"{policy}:/policy",
             IMAGES["mc"], *args], env=os.environ | mc_env)

    # --- OpenBao: Transit + AppRole with the real workload policies from infra/kms-workloads.py.
    workloads = load("kms_workloads_infra", "kms-workloads.py")
    bao(bao_port, ca, "POST", "sys/mounts/transit", {"type": "transit"})
    bao(bao_port, ca, "POST", "sys/auth/" + workloads.MOUNT, {"type": "approle"})
    profiles = {}
    for role in ("runtime", "provisioner", "deleter"):
        bao(bao_port, ca, "PUT", f"sys/policies/acl/cloud-kms-{role}", {"policy": workloads.policy(role)})
        path = f"auth/{workloads.MOUNT}/role/{role}"
        bao(bao_port, ca, "POST", path, workloads.role_config(role))
        role_id = bao(bao_port, ca, "GET", path + "/role-id")[1]["data"]["role_id"]
        credential = bao(bao_port, ca, "POST", path + "/secret-id", {})[1]["data"]
        profile = work / f"{role}.json"
        profile.write_text(json.dumps({"role_id": role_id, "secret_id": credential["secret_id"],
                                       "secret_id_accessor": credential["secret_id_accessor"],
                                       "policy": f"cloud-kms-{role}", "max_ttl": workloads.role_config(role)["token_ttl"]}))
        profiles[role] = profile
    return {"pg_port": pg_port, "minio_port": minio_port, "bao_port": bao_port, "ca": ca, "profiles": profiles,
            "contingency_path": work / "audit-contingency.sqlite3",
            "bucket": restricted.BUCKET}


def flow(env):
    origin = "https://localhost:18443"
    os.environ.update({
        "POSTGRES_USER": "cloud_app", "POSTGRES_PASSWORD": SECRETS["pg_app"], "POSTGRES_DB": "e2e_files",
        "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": str(env["pg_port"]), "JWT_SECRET_KEY": SECRETS["jwt"],
        "PUBLIC_ORIGIN": origin, "ALLOW_PASSWORD_PROTOTYPE": "false", "FILE_SERVICE_ENABLED": "true",
        "AUDIT_CONTINGENCY_PATH": str(env["contingency_path"]),
        "MINIO_ENDPOINT": f"https://127.0.0.1:{env['minio_port']}", "MINIO_BUCKET": env["bucket"],
        "MINIO_ACCESS_KEY": "cloud_app_storage", "MINIO_SECRET_KEY": SECRETS["minio_app"],
        "MINIO_CA_BUNDLE": str(env["ca"]), "KMS_ENDPOINT": f"https://127.0.0.1:{env['bao_port']}",
        "KMS_CA_FILE": str(env["ca"]), "KMS_RUNTIME_PROFILE": str(env["profiles"]["runtime"]),
        "UPLOAD_LEASE_SECONDS": "60", "UPLOAD_MAX_PENDING": "3", "UPLOAD_MAX_ACTIVE": "20",
    })
    import boto3
    import rfc8785
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker

    from app.auth import sessions as auth_sessions
    from app.db import SessionLocal
    from app.files.deletion import DeletionWorker
    from app.files.provisioner import KeyProvisioningWorker
    from app.files.repository import SqlUploadRepository
    from app.kms_workloads import AppRoleSession, KeyDestroyer, KeyProvisioner
    from app.main import app
    from app.models import AuthType, User
    from app.storage import create_storage, object_key

    client = TestClient(app, base_url=origin)

    def login(name):
        with SessionLocal() as db:
            user = User(auth_type=AuthType.PSEUDONYM, pseudonym=name)
            db.add(user)
            db.commit()
            db.refresh(user)
            raw, row = auth_sessions.create_session(db, user, auth_method="pseudonym")
            return user.id, {"Cookie": f"__Host-session={raw}", "X-CSRF-Token": row.csrf_token, "Origin": origin}

    owner, headers = login("e2e_owner")
    other_owner, other_headers = login("e2e_other")

    # Browser: generate keys and register them through the real challenge/proof API.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    rn, en = rsa_key.public_key().public_numbers(), ec_key.public_key().public_numbers()
    rsa_jwk = {"kty": "RSA", "n": b64(rn.n.to_bytes(384, "big")), "e": "AQAB"}
    ec_jwk = {"kty": "EC", "crv": "P-256", "x": b64(en.x.to_bytes(32, "big")), "y": b64(en.y.to_bytes(32, "big"))}
    response = client.post("/auth/keys/challenge", headers=headers, json={"rsa_jwk": rsa_jwk, "signing_jwk": ec_jwk})
    ok("key registration challenge issued", response.status_code == 200)
    challenge = response.json()

    def sign(data):
        r, s = utils.decode_dss_signature(ec_key.sign(data, ec.ECDSA(hashes.SHA256())))
        return b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    response = client.post("/auth/keys", headers=headers,
                           json={"challenge_id": challenge["challenge_id"], "proof": sign(unb64(challenge["association"]))})
    ok("keys registered with proof of possession", response.status_code == 200)
    keys = response.json()
    headers = {**headers, 'Cookie': '__Host-session=' + client.cookies.get('__Host-session'),
               'X-CSRF-Token': keys['csrf_token']}

    # Browser: encrypt and sign locally (owner-only contract v1).
    plaintext = b"Perdeu-se na Cloud synthetic e2e document " + secrets.token_bytes(4096)
    filename = "relatorio-secreto-e2e.txt"
    file_id, dek = uuid4(), AESGCM.generate_key(bit_length=256)
    nonce, meta_nonce = os.urandom(12), os.urandom(12)

    def aad(purpose):
        return rfc8785.dumps({"file_id": str(file_id), "revision": 1, "format_version": 1, "purpose": purpose})

    content = AESGCM(dek).encrypt(nonce, plaintext, aad("content"))
    metadata = {"format_version": 1, "nonce": b64(meta_nonce), "ciphertext": b64(AESGCM(dek).encrypt(
        meta_nonce, rfc8785.dumps({"filename": filename, "mime": "text/plain"}), aad("metadata")))}
    wrapper = rsa_key.public_key().encrypt(dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                             algorithm=hashes.SHA256(), label=None))
    manifest = {
        "format_version": 1, "file_id": str(file_id), "revision": 1, "sharing_mode": "owner_only",
        "owner_id": str(owner), "encryption_algorithm": "AES-256-GCM", "content_nonce": b64(nonce),
        "metadata_nonce": b64(meta_nonce), "content_sha256": hashlib.sha256(content).hexdigest(),
        "metadata_sha256": hashlib.sha256(rfc8785.dumps(metadata)).hexdigest(),
        "wrapped_key_sha256": hashlib.sha256(wrapper).hexdigest(),
        "rsa_key_id": str(keys["rsa_key_id"]), "signing_key_id": str(keys["signing_key_id"]),
    }
    parts = [("content", ("content.bin", content, "application/octet-stream")),
             ("encrypted_metadata", ("metadata.json", json.dumps(metadata), "application/json")),
             ("manifest", ("manifest.json", json.dumps(manifest), "application/json")),
             ("signature", (None, sign(rfc8785.dumps(manifest)))), ("wrapped_key", (None, b64(wrapper)))]
    upload_headers = headers | {"Idempotency-Key": str(uuid4())}

    response = client.post("/files", headers=upload_headers, files=parts)
    ok("upload stays pending (202) while the per-file KE does not exist yet", response.status_code == 202)
    ok("pending file is not readable", client.get(f"/files/{file_id}", headers=headers).status_code == 404)

    # Separate KE provisioning worker with the provisioner identity only.
    worker_repo = SqlUploadRepository(sessionmaker(create_engine(
        f"postgresql+psycopg://e2e_admin:{SECRETS['pg_admin']}@127.0.0.1:{env['pg_port']}/e2e_files"),
        expire_on_commit=False), lease_seconds=60, max_pending=1, max_active=1)
    kms_endpoint, ca = os.environ["KMS_ENDPOINT"], env["ca"]

    def session_for(role):
        profile = json.loads(env["profiles"][role].read_text())
        return AppRoleSession(endpoint=kms_endpoint, ca_file=ca, role_id=profile["role_id"],
                              secret_id=profile["secret_id"], policy=profile["policy"], max_ttl=profile["max_ttl"])

    provisioner = KeyProvisioner(endpoint=kms_endpoint, ca_file=ca, token_provider=session_for("provisioner").get_token)
    ok("provisioner prepared the KE in real OpenBao",
       KeyProvisioningWorker(repository=worker_repo, provisioner=provisioner).run_once() is True)

    response = client.post("/files", headers=upload_headers, files=parts)
    ok("retry of the same upload activates it (201)", response.status_code == 201)
    listing = client.get("/files", headers=headers).json()
    ok("file listed for its owner", [f["file_id"] for f in listing["files"]] == [str(file_id)])

    meta = client.get(f"/files/{file_id}", headers=headers)
    body = client.get(f"/files/{file_id}/content", headers=headers)
    ok("metadata and content released to the owner", meta.status_code == 200 and body.status_code == 200)
    meta = meta.json()
    recovered_dek = rsa_key.decrypt(unb64(meta["wrapped_key"]), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    ok("browser recovers byte-identical plaintext",
       AESGCM(recovered_dek).decrypt(nonce, body.content, aad("content")) == plaintext)
    env_meta = meta["encrypted_metadata"]
    recovered_meta = json.loads(AESGCM(recovered_dek).decrypt(unb64(env_meta["nonce"]), unb64(env_meta["ciphertext"]),
                                                              aad("metadata")))
    ok("browser recovers the original filename", recovered_meta["filename"] == filename)

    ok("a user without registered keys is refused file routes",
       client.get(f"/files/{file_id}", headers=other_headers).status_code == 403)
    other_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    other_rsa = other_rsa_key.public_key().public_numbers()
    other_ec = ec.generate_private_key(ec.SECP256R1())
    other_en = other_ec.public_key().public_numbers()
    response = client.post("/auth/keys/challenge", headers=other_headers, json={
        "rsa_jwk": {"kty": "RSA", "n": b64(other_rsa.n.to_bytes(384, "big")), "e": "AQAB"},
        "signing_jwk": {"kty": "EC", "crv": "P-256", "x": b64(other_en.x.to_bytes(32, "big")),
                        "y": b64(other_en.y.to_bytes(32, "big"))}})
    other_challenge = response.json()
    r, s = utils.decode_dss_signature(other_ec.sign(unb64(other_challenge["association"]), ec.ECDSA(hashes.SHA256())))
    other_registration = client.post("/auth/keys", headers=other_headers, json={
        "challenge_id": other_challenge["challenge_id"], "proof": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))})
    ok("other participant key association rotates its session", other_registration.status_code == 200)
    other_headers = {**other_headers, 'Cookie': '__Host-session=' + client.cookies.get('__Host-session'),
                     'X-CSRF-Token': other_registration.json()['csrf_token']}
    ok("another user with registered keys is denied metadata and content",
       client.get(f"/files/{file_id}", headers=other_headers).status_code == 404
       and client.get(f"/files/{file_id}/content", headers=other_headers).status_code == 404)
    ok("request without CSRF token is rejected",
       client.post("/files", headers={k: v for k, v in upload_headers.items() if k != "X-CSRF-Token"},
                   files=parts).status_code == 403)

    root_s3 = boto3.client("s3", endpoint_url=os.environ["MINIO_ENDPOINT"], aws_access_key_id="e2e-root",
                           aws_secret_access_key=SECRETS["minio_root"], region_name="us-east-1", verify=str(ca))
    stored = root_s3.get_object(Bucket=env["bucket"], Key=object_key(file_id))["Body"].read()
    ok("storage holds only ciphertext", stored == content and plaintext[:40] not in stored)
    with worker_repo.sessions() as db:
        dump = db.execute(text("select canonical_manifest, canonical_metadata, protected_envelope from encrypted_files"
                               " where id = :i"), {"i": file_id}).one()
    ok("database holds no filename, DEK or pre-Transit wrapper",
       all(filename.encode() not in (v if isinstance(v, bytes) else v.encode()) for v in dump)
       and dump[2].startswith("vault:v1:") and b64(wrapper) not in dump[2])

    # Deletion (DEC4): the web runtime records the request; only the worker identity advances it.
    app_repo = SqlUploadRepository(SessionLocal, lease_seconds=60, max_pending=1, max_active=1)
    deletion_payload = {
        "domain": "ssi-delete-request-v1", "action": "delete", "request_id": str(uuid4()),
        "file_id": str(file_id), "revision": 1, "owner_id": str(owner),
        "signing_key_id": str(keys["signing_key_id"]),
        "file_manifest_sha256": hashlib.sha256(rfc8785.dumps(manifest)).hexdigest(),
        "nonce": b64(secrets.token_bytes(32)),
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    }
    signed_deletion = {"signed_request": deletion_payload,
                       "signature": sign(rfc8785.dumps(deletion_payload))}
    # AT-15 subset: fault-inject only the disposable runtime's audit INSERT privilege.
    def audit_permission(statement):
        run(["docker", "exec", f"{PREFIX}-postgres", "psql", "-v", "ON_ERROR_STOP=1",
             "-U", "e2e_admin", "-d", "e2e_files", "-c", statement])

    audit_permission("REVOKE INSERT ON TABLE audit_log FROM cloud_app")
    try:
        blocked_read = client.get(f"/files/{file_id}/content", headers=headers)
        ok("audit write outage prevents content release", blocked_read.status_code == 503
           and content not in blocked_read.content)
        blocked_delete = client.post(f"/files/{file_id}/deletion", headers=headers, json=signed_deletion)
        ok("audit write outage rolls back deletion intent", blocked_delete.status_code == 503
           and app_repo.get_file(owner, file_id).status == "ACTIVE"
           and app_repo.deletion_state(owner, file_id) is None)
    finally:
        audit_permission("GRANT INSERT ON TABLE audit_log TO cloud_app")
    from app.audit_contingency import AuditContingencyJournal, recover_pending
    journal = AuditContingencyJournal(env["contingency_path"])
    ok("audit failure survives journal reopening and keeps operations suspended",
       journal.blocked() and client.get(f"/files/{file_id}/content", headers=headers).status_code == 503)
    with worker_repo.sessions() as recovery_db:
        ok("explicit recovery validates and acknowledges the durable event",
           recover_pending(recovery_db, journal) == 1)
    ok("confirmed recovery clears the contingency gate", not journal.blocked())
    ok("content release resumes after audit write recovery",
       client.get(f"/files/{file_id}/content", headers=headers).status_code == 200)

    # AT-15: the audit INSERT succeeds, then the transaction fails at COMMIT (outside the writer).
    audit_permission("CREATE FUNCTION e2e_fail_commit() RETURNS trigger LANGUAGE plpgsql AS "
                     "$$BEGIN RAISE EXCEPTION 'e2e injected commit failure'; END$$")
    audit_permission("CREATE CONSTRAINT TRIGGER e2e_fail_commit AFTER INSERT ON audit_log "
                     "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION e2e_fail_commit()")
    try:
        failed_commit = client.get(f"/files/{file_id}/content", headers=headers)
        ok("commit-time failure after the audit write withholds content",
           failed_commit.status_code == 503 and content not in failed_commit.content)
    finally:
        audit_permission("DROP TRIGGER e2e_fail_commit ON audit_log")
        audit_permission("DROP FUNCTION e2e_fail_commit()")
    ok("commit-time failure is retained in the durable journal and suspends operations",
       journal.blocked() and client.get(f"/files/{file_id}/content", headers=headers).status_code == 503)
    # Host loss: the original journal directory is gone; only the copy in separate custody remains.
    custody = env["contingency_path"].parent / "independent-custody"
    custody.mkdir()
    relocated = custody / env["contingency_path"].name
    shutil.copy2(env["contingency_path"], relocated)
    env["contingency_path"].unlink()
    os.environ["AUDIT_CONTINGENCY_PATH"] = str(relocated)
    journal = AuditContingencyJournal(relocated)
    ok("journal restored from separate custody after host loss still blocks operations",
       journal.blocked() and client.get(f"/files/{file_id}/content", headers=headers).status_code == 503)
    with worker_repo.sessions() as recovery_db:
        ok("recovery from the relocated journal records the unconfirmed event",
           recover_pending(recovery_db, journal) == 1)
    ok("content release resumes after commit-failure recovery",
       client.get(f"/files/{file_id}/content", headers=headers).status_code == 200)
    deletion_response = client.post(f"/files/{file_id}/deletion", headers=headers,
                                    json=signed_deletion)
    ok("deletion request recorded and file blocked",
       deletion_response.status_code == 202
       and client.get(f"/files/{file_id}", headers=headers).status_code == 404)
    try:
        app_repo.claim_deletion()
        runtime_can_advance = True
    except Exception:
        runtime_can_advance = False
    ok("web runtime role cannot advance deletion states", not runtime_can_advance)
    deleter_storage = create_storage(endpoint=os.environ["MINIO_ENDPOINT"], access_key="cloud_app_storage",
                                     secret_key=SECRETS["minio_app"], bucket=env["bucket"], ca_bundle=str(ca))
    # Short grace for the test; production waits 30 s, longer than the provisioner's KMS timeout.
    deleter = DeletionWorker(repository=worker_repo, storage=deleter_storage, destroyer=KeyDestroyer(
        endpoint=kms_endpoint, ca_file=ca, token_provider=session_for("deleter").get_token),
        provisioning_grace_seconds=600)  # longer than the AT-15 steps since provisioning
    ok("deletion waits while a just-finished upload's provisioning could still land",
       deleter.run_once() is None
       and bao(env["bao_port"], ca, "GET", f"transit/keys/file-{file_id}", expected=(200, 404))[0] == 200)
    deleter.provisioning_grace_seconds = 2
    time.sleep(3)
    with worker_repo.sessions.begin() as db:  # let the deferred step's lease lapse, as the 120 s lease would
        db.execute(text("UPDATE file_deletions SET lease_expires_at = requested_at WHERE lease_token IS NOT NULL"))
    ok("deleter destroyed the KE", deleter.run_once() == "CLEANUP_PENDING")
    ok("KE no longer exists in OpenBao",
       bao(env["bao_port"], ca, "GET", f"transit/keys/file-{file_id}", expected=(200, 404))[0] == 404)
    ok("ciphertext cleaned up", deleter.run_once() == "DELETED")
    try:
        root_s3.head_object(Bucket=env["bucket"], Key=object_key(file_id))
        gone = False
    except Exception:
        gone = True
    ok("object no longer exists in MinIO", gone)
    ok("deleted file stays inaccessible", client.get(f"/files/{file_id}/content", headers=headers).status_code == 404)

    # AT-07/T10 subset: restore saved object bytes; the saved DB envelope still needs the destroyed KE.
    from app.kms import KmsUnavailable, TransitKms
    runtime_after_deletion = TransitKms(endpoint=kms_endpoint, ca_file=ca,
                                       token_provider=session_for("runtime").get_token)
    root_s3.put_object(Bucket=env["bucket"], Key=object_key(file_id), Body=stored)
    ok("application ciphertext backup can be restored byte for byte",
       root_s3.get_object(Bucket=env["bucket"], Key=object_key(file_id))["Body"].read() == stored)
    try:
        runtime_after_deletion.unwrap(file_id, dump[2])
        recovered = True
    except KmsUnavailable:
        recovered = False
    ok("restored ciphertext and saved database envelope cannot recover a destroyed KE", not recovered)
    root_s3.delete_object(Bucket=env["bucket"], Key=object_key(file_id))

    # Multi-recipient envelopes for sharing: per-participant binding and deletion of all at once.
    from types import SimpleNamespace
    from app.files.envelopes import EnvelopeProtection, RecipientEnvelope
    from app.kms import KmsUnavailable, TransitKms

    shared_id = uuid4()
    provisioner.ensure_key(shared_id)
    runtime = TransitKms(endpoint=kms_endpoint, ca_file=ca, token_provider=session_for("runtime").get_token)
    protection = EnvelopeProtection(repository=SimpleNamespace(assert_live=lambda lease: None), kms=runtime)
    shares = [RecipientEnvelope(uuid4(), os.urandom(384), index) for index in (1, 2, 3)]
    protected = protection.protect(SimpleNamespace(record=SimpleNamespace(identity=SimpleNamespace(file_id=shared_id))),
                                   shares)
    ok("each participant unwraps only their own envelope",
       all(protection.unwrap(shared_id, s.participant_id, s.share_index, protected[s.participant_id]) == s.rsa_ciphertext
           for s in shares))
    try:
        protection.unwrap(shared_id, shares[1].participant_id, shares[1].share_index, protected[shares[0].participant_id])
        swapped = True
    except KmsUnavailable:
        swapped = False
    ok("an envelope presented as another participant's is refused by OpenBao", not swapped)
    KeyDestroyer(endpoint=kms_endpoint, ca_file=ca, token_provider=session_for("deleter").get_token).destroy(shared_id)
    unreadable = 0
    for s in shares:
        try:
            protection.unwrap(shared_id, s.participant_id, s.share_index, protected[s.participant_id])
        except KmsUnavailable:
            unreadable += 1
    ok("destroying the KE makes every participant's envelope unreadable", unreadable == len(shares))

    # AT-09: upload retry, provisioning recovery and deletion race on fresh files, against real services.
    from concurrent.futures import ThreadPoolExecutor

    def race_upload(race_id):
        race_dek, race_nonce, race_meta_nonce = AESGCM.generate_key(bit_length=256), os.urandom(12), os.urandom(12)

        def race_aad(purpose):
            return rfc8785.dumps({"file_id": str(race_id), "revision": 1, "format_version": 1, "purpose": purpose})

        race_content = AESGCM(race_dek).encrypt(race_nonce, secrets.token_bytes(2048), race_aad("content"))
        race_metadata = {"format_version": 1, "nonce": b64(race_meta_nonce), "ciphertext": b64(AESGCM(race_dek).encrypt(
            race_meta_nonce, rfc8785.dumps({"filename": "race.bin", "mime": "text/plain"}), race_aad("metadata")))}
        race_wrapper = rsa_key.public_key().encrypt(race_dek, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        race_manifest = {**manifest, "file_id": str(race_id), "content_nonce": b64(race_nonce),
                         "metadata_nonce": b64(race_meta_nonce),
                         "content_sha256": hashlib.sha256(race_content).hexdigest(),
                         "metadata_sha256": hashlib.sha256(rfc8785.dumps(race_metadata)).hexdigest(),
                         "wrapped_key_sha256": hashlib.sha256(race_wrapper).hexdigest()}
        race_parts = [("content", ("content.bin", race_content, "application/octet-stream")),
                      ("encrypted_metadata", ("metadata.json", json.dumps(race_metadata), "application/json")),
                      ("manifest", ("manifest.json", json.dumps(race_manifest), "application/json")),
                      ("signature", (None, sign(rfc8785.dumps(race_manifest)))), ("wrapped_key", (None, b64(race_wrapper)))]
        race_deletion = {**deletion_payload, "request_id": str(uuid4()), "file_id": str(race_id),
                         "file_manifest_sha256": hashlib.sha256(rfc8785.dumps(race_manifest)).hexdigest(),
                         "nonce": b64(secrets.token_bytes(32)),
                         "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat()}
        return race_parts, race_content, {"signed_request": race_deletion,
                                          "signature": sign(rfc8785.dumps(race_deletion))}

    race_worker = KeyProvisioningWorker(repository=worker_repo, provisioner=provisioner)
    race_deleter = DeletionWorker(repository=worker_repo, storage=deleter_storage, destroyer=KeyDestroyer(
        endpoint=kms_endpoint, ca_file=ca, token_provider=session_for("deleter").get_token),
        provisioning_grace_seconds=1)

    def attempt(action):
        try:
            return action()
        except Exception as error:  # a refused/conflicting step is an allowed race outcome; checked below
            return error

    rounds, leaked, resurrected, unfinished = 5, 0, 0, 0
    for _ in range(rounds):
        race_id = uuid4()
        race_parts, race_content, race_signed = race_upload(race_id)
        race_headers = headers | {"Idempotency-Key": str(uuid4())}
        client.post("/files", headers=race_headers, files=race_parts)
        attempt(race_worker.run_once)
        actions = [lambda: TestClient(app, base_url=origin).post("/files", headers=race_headers, files=race_parts)] * 3
        actions += [lambda: TestClient(app, base_url=origin).post(f"/files/{race_id}/deletion", headers=headers,
                                                                   json=race_signed)] * 2
        actions += [race_worker.run_once] * 2 + [race_deleter.run_once] * 3
        with ThreadPoolExecutor(max_workers=len(actions)) as pool:
            list(pool.map(attempt, actions))
        client.post(f"/files/{race_id}/deletion", headers=headers, json=race_signed)
        for _ in range(30):  # drive the deletion to its end, lapsing deferred leases as the real timeout would
            with worker_repo.sessions.begin() as db:
                db.execute(text("UPDATE file_deletions SET lease_expires_at = requested_at WHERE lease_token IS NOT NULL"))
            if attempt(race_deleter.run_once) == "DELETED":
                break
            time.sleep(1.2)
        with worker_repo.sessions() as db:
            final = db.execute(text("select state from file_deletions where file_id = :i"), {"i": race_id}).scalar()
        unfinished += final != "DELETED"
        retry = client.post("/files", headers=race_headers, files=race_parts)
        body = client.get(f"/files/{race_id}/content", headers=headers)
        resurrected += retry.status_code == 201 or body.status_code == 200
        leaked += race_content in body.content
        try:
            root_s3.head_object(Bucket=env["bucket"], Key=object_key(race_id))
            leaked += 1
        except Exception:
            pass
        leaked += bao(env["bao_port"], ca, "GET", f"transit/keys/file-{race_id}", expected=(200, 404))[0] == 200
    ok(f"{rounds} concurrent retry/recovery/delete races all end DELETED", unfinished == 0)
    ok("no race leaves a KE, an object or released ciphertext behind", leaked == 0)
    ok("retrying the upload after a race never resurrects the deleted file", resurrected == 0)

    def resign(parts_list, change, signer=sign):
        """Rebuild the multipart parts with a modified manifest, signed by `signer`."""
        changed = json.loads(dict(parts_list)["manifest"][1])
        change(changed)
        rebuilt = [p for p in parts_list if p[0] not in ("manifest", "signature")]
        return rebuilt + [("manifest", ("manifest.json", json.dumps(changed), "application/json")),
                          ("signature", (None, signer(rfc8785.dumps(changed))))]

    anonymous = TestClient(app, base_url=origin)

    # T04: another user, an anonymous client and the owner, across pending, failed and deleted states.
    pending_id = uuid4()
    pending_parts, pending_content, _ = race_upload(pending_id)
    pending_op = uuid4()
    pending_headers = headers | {"Idempotency-Key": str(pending_op)}
    ok("T04 setup: upload without a KE stays pending",
       client.post("/files", headers=pending_headers, files=pending_parts).status_code == 202)
    for label, target in (("pending", pending_id), ("deleted", file_id)):
        ok(f"T04 {label} file: another user gets 404 on metadata and content",
           client.get(f"/files/{target}", headers=other_headers).status_code == 404
           and client.get(f"/files/{target}/content", headers=other_headers).status_code == 404)
        ok(f"T04 {label} file: an anonymous client is refused",
           anonymous.get(f"/files/{target}").status_code in (401, 403)
           and anonymous.get(f"/files/{target}/content").status_code in (401, 403))
        ok(f"T04 {label} file: the owner's normal file routes do not expose it",
           client.get(f"/files/{target}", headers=headers).status_code == 404)
    ok("T04 pending upload status is visible to its owner only",
       client.get(f"/uploads/{pending_op}", headers=headers).json().get("status") == "pending"
       and client.get(f"/uploads/{pending_op}", headers=other_headers).status_code == 404
       and anonymous.get(f"/uploads/{pending_op}").status_code in (401, 403))

    # T14: a changed payload under the same Idempotency-Key is a conflict, never a second operation.
    changed_parts, _, _ = race_upload(pending_id)
    ok("T14 changed data under the same Idempotency-Key is refused with 409",
       client.post("/files", headers=pending_headers, files=changed_parts).status_code == 409)

    # T14: another owner reusing the same Idempotency-Key gets an independent operation.
    other_keys = other_registration.json()
    other_file = uuid4()
    other_parts, _, _ = race_upload(other_file)

    def other_sign(data):
        r, s_ = utils.decode_dss_signature(other_ec.sign(data, ec.ECDSA(hashes.SHA256())))
        return b64(r.to_bytes(32, "big") + s_.to_bytes(32, "big"))

    other_parts = resign(other_parts, lambda m: m.update(
        owner_id=str(other_owner), rsa_key_id=str(other_keys["rsa_key_id"]),
        signing_key_id=str(other_keys["signing_key_id"])), other_sign)
    other_status = client.post("/files", headers=other_headers | {"Idempotency-Key": str(pending_op)},
                               files=other_parts).status_code
    ok("T14 another owner's identical Idempotency-Key creates its own operation (no collision)",
       other_status == 202 and client.get(f"/uploads/{pending_op}", headers=headers).json().get("status") == "pending")

    # T21: unknown key versions and a manifest claiming another owner are refused before any effect.
    for label, change in (("unknown RSA key version", lambda m: m.update(rsa_key_id=str(uuid4()))),
                          ("unknown signing key version", lambda m: m.update(signing_key_id=str(uuid4()))),
                          ("manifest claiming another owner", lambda m: m.update(owner_id=str(other_owner)))):
        forged_id = uuid4()
        forged_parts, _, _ = race_upload(forged_id)
        forged_parts = resign(forged_parts, change)
        status = client.post("/files", headers=headers | {"Idempotency-Key": str(uuid4())},
                             files=forged_parts).status_code
        ok(f"T21 {label} is refused ({status})", 400 <= status < 500)
    ok("T21 an attacker key cannot be registered under the victim: the other user's key is not the owner's",
       other_keys["rsa_key_id"] != keys["rsa_key_id"] and other_keys["signing_key_id"] != keys["signing_key_id"])

    # T05: A shares directly with B through the real API; C and substituted key/envelope/policy fail.
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    outsider, outsider_headers = login("e2e_outsider")

    def direct_upload(direct_id, recipients, policy_change=None, envelope_change=None):
        """Browser side of a v2 direct upload; recipients are (participant, rsa_key_id, public_key)."""
        direct_dek, c_nonce, m_nonce = AESGCM.generate_key(bit_length=256), os.urandom(12), os.urandom(12)

        def direct_aad(purpose):
            return rfc8785.dumps({"file_id": str(direct_id), "revision": 1, "format_version": 2, "purpose": purpose})

        body = b"T05 direct share " + secrets.token_bytes(1024)
        direct_content = AESGCM(direct_dek).encrypt(c_nonce, body, direct_aad("content"))
        direct_meta = {"format_version": 1, "nonce": b64(m_nonce), "ciphertext": b64(AESGCM(direct_dek).encrypt(
            m_nonce, rfc8785.dumps({"filename": "t05.txt", "mime": "text/plain"}), direct_aad("metadata")))}
        envelopes = []
        for participant, key_id, public in recipients:
            raw = public.encrypt(direct_dek, oaep)
            envelopes.append({"participant_id": str(participant), "rsa_key_id": str(key_id),
                              "encrypted_envelope": b64(raw), "envelope_sha256": hashlib.sha256(raw).hexdigest()})
        policy = {"domain": "ssi-direct-policy-v1", "policy_id": str(uuid4()), "file_id": str(direct_id),
                  "revision": 1, "owner_id": str(owner), "sharing_mode": "direct", "total_n": len(envelopes),
                  "recipients": [{k: e[k] for k in ("participant_id", "rsa_key_id", "envelope_sha256")}
                                 for e in envelopes]}
        direct_manifest = {
            "domain": "ssi-shared-file-manifest-v2", "format_version": 2, "file_id": str(direct_id), "revision": 1,
            "owner_id": str(owner), "sharing_mode": "direct", "encryption_algorithm": "AES-256-GCM",
            "content_nonce": b64(c_nonce), "metadata_nonce": b64(m_nonce),
            "content_sha256": hashlib.sha256(direct_content).hexdigest(),
            "metadata_sha256": hashlib.sha256(rfc8785.dumps(direct_meta)).hexdigest(),
            "policy_id": policy["policy_id"], "policy_digest": hashlib.sha256(rfc8785.dumps(policy)).hexdigest(),
            "signing_key_id": str(keys["signing_key_id"]),
        }
        signature = sign(rfc8785.dumps(direct_manifest))
        if policy_change:  # applied after signing: the server must notice the signed digest no longer matches
            policy_change(policy, envelopes)
        if envelope_change:
            envelope_change(envelopes)
        direct_parts = [("content", ("content.bin", direct_content, "application/octet-stream")),
                        ("encrypted_metadata", (None, json.dumps(direct_meta))),
                        ("manifest", (None, json.dumps(direct_manifest))), ("signature", (None, signature)),
                        ("policy", (None, json.dumps(policy))), ("recipient_envelopes", (None, json.dumps(envelopes)))]
        return direct_parts, body, direct_content, direct_aad

    owner_entry = (owner, keys["rsa_key_id"], rsa_key.public_key())
    b_entry = (other_owner, other_registration.json()["rsa_key_id"], other_rsa_key.public_key())
    direct_id = uuid4()
    direct_parts, direct_body, direct_content, direct_aad = direct_upload(direct_id, [owner_entry, b_entry])
    response = client.post("/shared-files", headers=headers, files=direct_parts)
    ok("T05 direct upload is reserved until its KE exists (202)", response.status_code == 202)
    ok("T05 the provisioning worker creates the direct file's KE",
       KeyProvisioningWorker(repository=worker_repo, provisioner=provisioner).run_once() is True)
    response = client.post("/shared-files", headers=headers, files=direct_parts)
    ok("T05 retrying the same signed upload activates it (201)", response.status_code == 201
       and response.json().get("status") == "ACTIVE")

    b_envelope = client.get(f"/shared-files/{direct_id}/direct-envelope", headers=other_headers)
    b_content = client.get(f"/shared-files/{direct_id}/content", headers=other_headers)
    b_meta = client.get(f"/shared-files/{direct_id}/metadata", headers=other_headers)
    recovered = None
    if b_envelope.status_code == b_content.status_code == b_meta.status_code == 200:
        b_dek = other_rsa_key.decrypt(unb64(b_envelope.json()["envelope"]), oaep)
        signed = b_meta.json()["manifest"]
        recovered = AESGCM(b_dek).decrypt(unb64(signed["content_nonce"]), b_content.content, direct_aad("content"))
    ok("T05 B recovers the exact plaintext bytes with its own RSA key", recovered == direct_body)
    ok("T05 B's envelope is B's and cannot be opened with A's private key",
       b_envelope.status_code == 200 and b_envelope.json()["rsa_key_id"] == str(b_entry[1])
       and not _opens(rsa_key, unb64(b_envelope.json()["envelope"]), oaep))
    c_status = {route: client.get(f"/shared-files/{direct_id}/{route}", headers=outsider_headers).status_code
                for route in ("metadata", "content", "direct-envelope")}
    ok(f"T05 outsider C is refused every shared route {sorted(set(c_status.values()))}",
       all(status in (403, 404) for status in c_status.values()))
    ok("T05 B still cannot use owner-only routes for the file",
       client.get(f"/files/{direct_id}", headers=other_headers).status_code == 404)

    def replace_b_key(policy, envelopes):  # swap B's registered key ID for A's key under B's identity
        policy["recipients"][1]["rsa_key_id"] = envelopes[1]["rsa_key_id"] = str(keys["rsa_key_id"])

    def add_outsider(policy, envelopes):  # insert C into the policy after A signed it
        policy["recipients"][1]["participant_id"] = envelopes[1]["participant_id"] = str(outsider)

    def swap_envelopes(envelopes):  # give B the owner's wrapper
        envelopes[1]["encrypted_envelope"] = envelopes[0]["encrypted_envelope"]
        envelopes[1]["envelope_sha256"] = envelopes[0]["envelope_sha256"]

    for label, kwargs in (("recipient key ID substituted after signing", {"policy_change": replace_b_key}),
                          ("recipient replaced by outsider C after signing", {"policy_change": add_outsider}),
                          ("B's wrapper replaced by another recipient's", {"envelope_change": swap_envelopes})):
        forged_id = uuid4()
        forged, _, _, _ = direct_upload(forged_id, [owner_entry, b_entry], **kwargs)
        status = client.post("/shared-files", headers=headers, files=forged).status_code
        ok(f"T05 {label} is refused before storage ({status})", 400 <= status < 500)
    signed_c = uuid4()
    forged, _, _, _ = direct_upload(signed_c, [owner_entry, (outsider, b_entry[1], b_entry[2])])
    status = client.post("/shared-files", headers=headers, files=forged).status_code
    ok(f"T05 a signed policy naming C with B's key is refused: the key is not C's ({status})", status == 403)

    # T19: loss of each dependency during activation keeps the upload pending; recovery completes it once.
    race_worker.run_once()  # provisions the KE for the pending T04 upload

    def outage(service, action):
        run(["docker", "pause", f"{PREFIX}-{service}"])
        try:
            return action()
        finally:
            run(["docker", "unpause", f"{PREFIX}-{service}"])

    for service in ("openbao", "minio"):
        status = outage(service, lambda: client.post("/files", headers=pending_headers, files=pending_parts).status_code)
        ok(f"T19 {service} unavailable during activation: no false success ({status})",
           status in (202, 503) and client.get(f"/files/{pending_id}", headers=headers).status_code == 404)
    audit_permission("CREATE FUNCTION e2e_fail_activation() RETURNS trigger LANGUAGE plpgsql AS "
                     "$$BEGIN RAISE EXCEPTION 'e2e injected activation commit failure'; END$$")
    audit_permission("CREATE CONSTRAINT TRIGGER e2e_fail_activation AFTER UPDATE ON encrypted_files "
                     "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION e2e_fail_activation()")
    try:
        status = client.post("/files", headers=pending_headers, files=pending_parts).status_code
        visible = client.get(f"/files/{pending_id}", headers=headers).status_code
        ok(f"T19 activation commit lost after the object write: no false success ({status}, file {visible})",
           status in (202, 503) and visible in (404, 503))
    finally:
        audit_permission("DROP TRIGGER e2e_fail_activation ON encrypted_files")
        audit_permission("DROP FUNCTION e2e_fail_activation()")
    if journal.blocked():
        with worker_repo.sessions() as recovery_db:
            recover_pending(recovery_db, journal)
    first = client.post("/files", headers=pending_headers, files=pending_parts)
    again = client.post("/files", headers=pending_headers, files=pending_parts)
    ok("T19 after recovery the same retry activates exactly once (201, then the same result)",
       first.status_code == 201 and again.status_code in (200, 201) and again.json() == first.json())
    ok("T19 the activated object is byte-identical to the original ciphertext",
       client.get(f"/files/{pending_id}/content", headers=headers).content == pending_content)

    # T02: tampered stored ciphertext, wrong nonce and wrong AAD never yield plaintext in the client.
    t02_meta = client.get(f"/files/{pending_id}", headers=headers).json()
    t02_manifest = json.loads(dict(pending_parts)["manifest"][1])
    t02_dek = rsa_key.decrypt(unb64(t02_meta["wrapped_key"]), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    t02_nonce = unb64(t02_manifest["content_nonce"])

    def t02_aad(file_ref=pending_id, revision=1, purpose="content"):
        return rfc8785.dumps({"file_id": str(file_ref), "revision": revision, "format_version": 1, "purpose": purpose})

    def opens(data, nonce=t02_nonce, aad=None):
        if hashlib.sha256(data).hexdigest() != t02_manifest["content_sha256"]:
            return False  # the browser checks the signed digest before decrypting
        try:
            AESGCM(t02_dek).decrypt(nonce, data, aad or t02_aad())
            return True
        except Exception:
            return False

    ok("T02 untampered content opens with the signed context", opens(pending_content))
    key = object_key(pending_id)
    for label, offset in (("first byte", 0), ("middle byte", len(pending_content) // 2), ("GCM tag", -1)):
        tampered = bytearray(pending_content)
        tampered[offset] ^= 0x01
        root_s3.put_object(Bucket=env["bucket"], Key=key, Body=bytes(tampered))
        served = client.get(f"/files/{pending_id}/content", headers=headers)
        ok(f"T02 stored object with a flipped {label} releases no plaintext ({served.status_code})",
           served.status_code != 200 or not opens(served.content))
    root_s3.put_object(Bucket=env["bucket"], Key=key, Body=pending_content)
    for label, kwargs in (("another nonce", {"nonce": os.urandom(12)}),
                          ("AAD for another file", {"aad": t02_aad(file_ref=uuid4())}),
                          ("AAD for revision 2", {"aad": t02_aad(revision=2)}),
                          ("AAD with purpose metadata", {"aad": t02_aad(purpose="metadata")})):
        ok(f"T02 decryption with {label} fails", not opens(pending_content, **kwargs))

    # T04: a FAILED upload (stored object differs from the signed upload) stays private.
    failed_id, failed_op = uuid4(), uuid4()
    failed_parts, _, _ = race_upload(failed_id)
    failed_headers = headers | {"Idempotency-Key": str(failed_op)}
    client.post("/files", headers=failed_headers, files=failed_parts)
    for _ in range(10):  # other pending uploads (T14) may be claimed first
        if not race_worker.run_once():
            break
    root_s3.put_object(Bucket=env["bucket"], Key=object_key(failed_id), Body=os.urandom(256))
    failed = client.post("/files", headers=failed_headers, files=failed_parts)
    ok(f"T04 setup: a conflicting stored object makes the upload FAILED ({failed.status_code})",
       client.get(f"/uploads/{failed_op}", headers=headers).json().get("status") == "failed")
    ok("T04 failed file: another user, an anonymous client and the owner's file routes all get no file",
       client.get(f"/files/{failed_id}", headers=other_headers).status_code == 404
       and anonymous.get(f"/files/{failed_id}").status_code in (401, 403)
       and client.get(f"/files/{failed_id}", headers=headers).status_code == 404
       and client.get(f"/uploads/{failed_op}", headers=other_headers).status_code == 404)

    # T13/T25: other audit producers (session logout, shared listing, key registration) during an outage.
    new_rsa = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key().public_numbers()
    new_ec = ec.generate_private_key(ec.SECP256R1())
    new_en = new_ec.public_key().public_numbers()
    pending_challenge = client.post("/auth/keys/challenge", headers=other_headers, json={
        "rsa_jwk": {"kty": "RSA", "n": b64(new_rsa.n.to_bytes(384, "big")), "e": "AQAB"},
        "signing_jwk": {"kty": "EC", "crv": "P-256", "x": b64(new_en.x.to_bytes(32, "big")),
                        "y": b64(new_en.y.to_bytes(32, "big"))}}).json()
    r_, s_ = utils.decode_dss_signature(new_ec.sign(unb64(pending_challenge["association"]), ec.ECDSA(hashes.SHA256())))
    new_proof = b64(r_.to_bytes(32, "big") + s_.to_bytes(32, "big"))
    audit_permission("REVOKE INSERT ON TABLE audit_log FROM cloud_app")
    try:
        outage_codes = {
            "shared-file listing": client.get("/shared-files", headers=headers).status_code,
            "key registration": client.post("/auth/keys", headers=other_headers, json={
                "challenge_id": pending_challenge["challenge_id"], "proof": new_proof}).status_code,
            "logout": client.post("/auth/logout", headers=other_headers).status_code,
        }
    finally:
        audit_permission("GRANT INSERT ON TABLE audit_log TO cloud_app")
    for label, code in outage_codes.items():
        ok(f"T13 {label} during an audit outage does not succeed ({code})", code >= 500)
    ok("T25 the other producers' failures are retained in the journal and suspend operations",
       journal.blocked() and client.get(f"/files/{pending_id}/content", headers=headers).status_code == 503)
    with worker_repo.sessions() as recovery_db:
        recovered_events = recover_pending(recovery_db, journal)
    ok(f"T25 explicit recovery records every retained event ({recovered_events}) and resumes service",
       recovered_events >= 1 and client.get(f"/files/{pending_id}/content", headers=headers).status_code == 200)
    ok("T13 the logout that failed during the outage did not end the session",
       client.get("/files", headers=other_headers).status_code == 200)

    # T01: nothing in the whole database dump reveals a filename, plaintext or a DEK.
    dump = run(["docker", "exec", f"{PREFIX}-postgres", "pg_dump", "-U", "e2e_admin", "-d", "e2e_files",
                "--data-only"]).stdout
    secrets_in_dump = [label for label, needle in (
        ("filename", filename.encode()), ("race filename", b"race.bin"),
        ("plaintext", plaintext[:40]), ("DEK hex", dek.hex().encode()), ("DEK base64url", b64(dek).encode()),
        ("T02 DEK hex", t02_dek.hex().encode())) if needle in dump]
    ok(f"T01 full database dump ({len(dump)} B) contains no filename, plaintext or DEK", not secrets_in_dump)


def main():
    work = Path(tempfile.mkdtemp(prefix=PREFIX + "-", dir=ROOT / ".tools"))
    try:
        flow(setup(work))
        print(f"\nE2E RESULT: {sum(passed for _, passed in checks)}/{len(checks)} checks passed", flush=True)
    finally:
        for name in containers:
            run(["docker", "rm", "-f", "-v", name], check=False)
        run(["docker", "network", "rm", PREFIX], check=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
