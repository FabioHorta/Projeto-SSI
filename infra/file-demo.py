"""Isolated encrypted-file demo with direct/collective sharing; local or configured public origin.

    python infra/file-demo.py prepare   # generate protected synthetic credentials and TLS once
    python infra/file-demo.py up        # start, initialise/unseal OpenBao, migrate, apply roles, start app
    python infra/file-demo.py status
    python infra/file-demo.py session   # development-only login: prints a synthetic user's session cookie
    python infra/file-demo.py oidc      # create a separate Authentik client + 2 synthetic users (needs Authentik)
    python infra/file-demo.py oidc-remove
    python infra/file-demo.py scenario envelopes|worm   # readable demonstrations against the live demo
    python infra/file-demo.py down      # stop, keeping data
    python infra/file-demo.py destroy --yes   # remove containers, volumes and this demo's secrets

Run with a Python that has the backend dependencies (e.g. .tools/ci-tests). Nothing here touches the
project OpenBao/MinIO/PostgreSQL, their shares or the shared authentication demo. This demo's own
OpenBao uses a single unseal share stored next to its other synthetic secrets: acceptable for an
isolated local demo, not a custody model (see docs/operations/OPENBAO-CUSTODY-RECORD.md).
"""

import argparse
import importlib.util
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from file_demo_workloads import workload_session

ROOT = Path(__file__).resolve().parent.parent
DIRECTORY = ROOT / "secrets/file-demo"
COMPOSE = ["docker", "compose", "--env-file", str(DIRECTORY / "compose.env"), "-f", str(ROOT / "deploy/file-demo.yaml")]
LOCAL_ORIGIN = "https://localhost:18443"


def _configured_origin():
    """Public origin chosen with 'public URL' (stored in compose.env), otherwise the loopback origin."""
    path = DIRECTORY / "compose.env"
    if path.exists():
        for line in path.read_text().splitlines():
            if line.startswith("FILE_DEMO_PUBLIC_ORIGIN="):
                return line.partition("=")[2].strip() or LOCAL_ORIGIN
    return LOCAL_ORIGIN


ORIGIN = _configured_origin()
DATABASE = "cloud_file_demo"
MC_IMAGE = "perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "infra" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args, *, check=True, data=None, env=None, cwd=ROOT, timeout=300):
    result = subprocess.run(args, input=data, capture_output=True, env=env, cwd=cwd, timeout=timeout)
    if check and result.returncode:
        # Diagnostics can contain credentials; show only the failing step.
        raise SystemExit(f"FAILED: {' '.join(str(a) for a in args[:4])} (diagnostics withheld)")
    return result


def env_file(name):
    return dict(line.split("=", 1) for line in (DIRECTORY / name).read_text().splitlines() if "=" in line)


def secret(name):
    """Read a synthetic credential, generating it once if this demo predates it."""
    path = DIRECTORY / "credentials.json"
    values = json.loads(path.read_text())
    if name not in values:
        values[name] = secrets.token_hex(24)
        path.write_text(json.dumps(values))
    return values[name]


ANCHOR_BUCKET = "audit-anchor"


# ---- prepare --------------------------------------------------------------------------------------

TLS_DAYS = 90


def issue_tls(e2e=None):
    """Issue the demo CA and localhost/minio/openbao certificate; services read copies per role."""
    e2e = e2e or load("e2e_owner_flow", "e2e-owner-flow.py")
    e2e.tls_material(DIRECTORY / "tls", days=TLS_DAYS)
    for target in ("server", "minio"):
        shutil.copy(DIRECTORY / "tls/public.crt", DIRECTORY / f"tls/{target}/public.crt")
        shutil.copy(DIRECTORY / "tls/private.key", DIRECTORY / f"tls/{target}/private.key")


def renew_tls_if_needed():
    from cryptography import x509
    from datetime import datetime, timedelta, timezone

    certificate = x509.load_pem_x509_certificate((DIRECTORY / "tls/public.crt").read_bytes())
    try:
        certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        strict_ready = True
    except x509.ExtensionNotFound:
        strict_ready = False  # older demo certificates fail Python 3.13 strict verification
    if strict_ready and certificate.not_valid_after_utc - datetime.now(timezone.utc) > timedelta(days=7):
        return False
    issue_tls()
    print("Renewed the demo TLS certificates (the browser must trust the new secrets/file-demo/tls/ca.pem).")
    return True


def prepare():
    if DIRECTORY.exists():
        raise SystemExit("Demo material already exists; use 'destroy --yes' first to regenerate.")
    tls_tool = load("minio_tls", "minio-tls.py")
    e2e = load("e2e_owner_flow", "e2e-owner-flow.py")
    tls_tool.protect_directory(DIRECTORY)
    values = {name: secrets.token_hex(24) for name in
              ("pg_admin", "pg_app", "pg_worker", "minio_root", "minio_app", "minio_deleter",
               "minio_anchor", "minio_anchor_confirm", "minio_anchor_verifier", "jwt")}

    def write(name, text):
        path = DIRECTORY / name
        path.parent.mkdir(parents=True, exist_ok=True)
        tls_tool.write_exclusive(path, text.encode("utf-8"))

    write("credentials.json", json.dumps(values))
    for sub in ("tls/server", "tls/minio", "workloads", "openbao"):
        (DIRECTORY / sub).mkdir(parents=True, exist_ok=True)
    issue_tls(e2e)

    write("compose.env", f"FILE_DEMO_SECRETS_DIR={DIRECTORY.as_posix()}\n")
    write("db.env", f"POSTGRES_USER=file_demo_admin\nPOSTGRES_PASSWORD={values['pg_admin']}\nPOSTGRES_DB={DATABASE}\n")
    write("minio.env", f"MINIO_ROOT_USER=file-demo-root\nMINIO_ROOT_PASSWORD={values['minio_root']}\n")
    write("backend.env", "\n".join([
        f"POSTGRES_DB={DATABASE}", "POSTGRES_USER=cloud_app", f"POSTGRES_PASSWORD={values['pg_app']}",
        f"JWT_SECRET_KEY={values['jwt']}", "MINIO_ACCESS_KEY=cloud_app_storage",
        f"MINIO_SECRET_KEY={values['minio_app']}", "FILE_SERVICE_ENABLED=true", "UPLOAD_LEASE_SECONDS=120",
        "UPLOAD_MAX_PENDING=3", "UPLOAD_MAX_ACTIVE=20", "ALLOW_PASSWORD_PROTOTYPE=false"]) + "\n")
    worker_db = f"postgresql+psycopg://cloud_file_worker:{values['pg_worker']}@postgres:5432/{DATABASE}"
    common = (f"WORKER_DATABASE_URL={worker_db}\nKMS_ENDPOINT=https://openbao:8200\n"
              "KMS_CA_FILE=/run/ca/ca.pem\nKMS_WORKER_PROFILE=/run/secrets/kms.json\n")
    write("worker-provisioner.env", common)
    write("worker-deleter.env", common + "STORAGE_ENDPOINT=https://minio:9000\n"
          f"STORAGE_DELETER_ACCESS_KEY=cloud_file_deleter\nSTORAGE_DELETER_SECRET_KEY={values['minio_deleter']}\n"
          "STORAGE_BUCKET=cloud-ciphertext\nSTORAGE_CA_FILE=/run/ca/ca.pem\n")
    write("openbao/config.hcl", 'ui = false\napi_addr = "https://openbao:8200"\ncluster_addr = "https://openbao:8201"\n'
          'storage "raft" {\n  path = "/openbao/data"\n  node_id = "file-demo-kms-1"\n}\n'
          'listener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_min_version = "tls12"\n'
          '  tls_cert_file = "/tls/public.crt"\n  tls_key_file = "/tls/private.key"\n}\n')
    write("nginx.conf", NGINX)
    print("PASS: protected synthetic demo material prepared in secrets/file-demo (values not printed).")


NGINX = r"""worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 256; }
http {
  client_body_temp_path /tmp/body; proxy_temp_path /tmp/proxy; fastcgi_temp_path /tmp/fcgi;
  uwsgi_temp_path /tmp/uwsgi; scgi_temp_path /tmp/scgi;
  access_log off;
  server_tokens off;
  include /etc/nginx/mime.types;
  # The strict application CSP must not reach Authentik's own pages: it would block the inline
  # bootstrap that sets Authentik's /identity base path. An empty value makes nginx omit the header.
  map $uri $app_csp {
    ~^/identity/ "";
    default "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
  }
  server {
    listen 18443 ssl;
    server_name localhost;
    ssl_certificate /run/tls/public.crt;
    ssl_certificate_key /run/tls/private.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 13m;
    add_header Content-Security-Policy $app_csp always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    add_header Strict-Transport-Security "max-age=300" always;
    # Only the browser application files are served; tests and manifests are not.
    location = / { root /usr/share/nginx/frontend; try_files /index.html =404; }
    location ~ ^/(index\.html|main\.js|shared-flow\.js|key-trust\.js|style\.css)$ { root /usr/share/nginx/frontend; }
    location ~ ^/api/[a-z-]+\.js$ { root /usr/share/nginx/frontend; }
    location /crypto/src/ { root /usr/share/nginx/frontend; }
    location /crypto/vendor/ { root /usr/share/nginx/frontend; }
    location ~ ^/(auth|files|uploads|shared-files|open-requests|deletion-requests|audit)(/|$) {
      proxy_pass http://127.0.0.1:8000;
      proxy_set_header Host $http_host;
      # Overwrite any client-sent value so per-IP rate limits see the real peer, not a spoofed one.
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_http_version 1.1;
      proxy_read_timeout 60s;
    }
@IDENTITY@
    location / { return 404; }
  }
}
"""


# Only the Authentik routes needed for the OIDC login, each with a verified upstream certificate.
# Host is the configured origin, so the per-provider issuer is always <origin>/identity/....
IDENTITY_PROXY = """      proxy_pass https://authentik-server:9443;
      proxy_ssl_verify on;
      proxy_ssl_verify_depth 2;
      proxy_ssl_server_name on;
      proxy_ssl_name localhost;
      proxy_ssl_trusted_certificate /run/ca/authentik.pem;
      proxy_set_header Host @PUBLIC_HOST@;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header X-Forwarded-For "";
      proxy_set_header Forwarded "";
      proxy_http_version 1.1;
      proxy_read_timeout 60s;"""
FLOWS = "(default-authentication-flow|default-provider-authorization-implicit-consent)"
IDENTITY_ROUTES = [
    ("= /identity/application/o/authorize/", "GET"),
    ("= /identity/application/o/token/", "POST"),
    ("= /identity/application/o/ssi-file-demo/.well-known/openid-configuration", "GET"),
    ("= /identity/application/o/ssi-file-demo/jwks/", "GET"),
    ("= /identity/api/v3/root/config/", "GET"),
    ("= /identity/api/v3/core/brands/current/", "GET"),
    (f"~ ^/identity/if/flow/{FLOWS}/$", "GET"),
    (f"~ ^/identity/api/v3/flows/executor/{FLOWS}/$", "GET POST"),
    ("~ ^/identity/static/[A-Za-z0-9_./-]+$", "GET"),
]
NGINX = NGINX.replace("@IDENTITY@", "\n".join(
    f"    location {match} {{\n      limit_except {methods} {{ deny all; }}\n{IDENTITY_PROXY}\n    }}"
    for match, methods in IDENTITY_ROUTES)).replace("@PUBLIC_HOST@", ORIGIN.split("://", 1)[1])

# ---- up -------------------------------------------------------------------------------------------

def bao(method, path, payload=None, token=None, expected=(200, 204)):
    context = ssl.create_default_context(cafile=str(DIRECTORY / "tls/ca.pem"))
    headers = {"Content-Type": "application/json"} | ({"X-Vault-Token": token} if token else {})
    request = urllib.request.Request(f"https://localhost:18200/v1/{path}", method=method, headers=headers,
                                     data=None if payload is None else json.dumps(payload).encode())
    try:
        with urllib.request.urlopen(request, context=context, timeout=10) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    if status not in expected:
        raise SystemExit(f"FAILED: OpenBao {method} {path.split('/')[0]} -> {status}")
    return status, (json.loads(body) if body else {})


def wait(label, probe, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except (OSError, SystemExit, ValueError):
            pass
        time.sleep(2)
    raise SystemExit(f"FAILED: {label} did not become ready")


def openbao():
    wait("OpenBao", lambda: bao("GET", "sys/health", expected=(200, 429, 472, 473, 501, 503))[0] in (200, 501, 503))
    init_path = DIRECTORY / "openbao/init.json"
    if bao("GET", "sys/init")[1]["initialized"] is False:
        _, init = bao("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        # Persist the whole response before interpreting it: losing it would make this instance unusable.
        load("minio_tls", "minio-tls.py").write_exclusive(init_path, json.dumps(init).encode())
        fresh = True
    else:
        fresh = False
    init = json.loads(init_path.read_text())
    if bao("GET", "sys/seal-status")[1]["sealed"]:
        bao("PUT", "sys/unseal", {"key": init["keys_base64"][0]})
    token = init["root_token"]
    if not fresh:
        return
    workloads = load("kms_workloads_infra", "kms-workloads.py")
    bao("POST", "sys/mounts/transit", {"type": "transit"}, token)
    bao("POST", "sys/auth/" + workloads.MOUNT, {"type": "approle"}, token)
    for role in ("runtime", "provisioner", "deleter"):
        bao("PUT", f"sys/policies/acl/cloud-kms-{role}", {"policy": workloads.policy(role)}, token)
        path = f"auth/{workloads.MOUNT}/role/{role}"
        bao("POST", path, workloads.role_config(role), token)
        role_id = bao("GET", path + "/role-id", token=token)[1]["data"]["role_id"]
        credential = bao("POST", path + "/secret-id", {}, token)[1]["data"]
        (DIRECTORY / f"workloads/{role}.json").write_text(json.dumps({
            "role_id": role_id, "secret_id": credential["secret_id"],
            "secret_id_accessor": credential["secret_id_accessor"], "policy": f"cloud-kms-{role}",
            "max_ttl": workloads.role_config(role)["token_ttl"]}))


WORKER_GRANTS = [
    "GRANT SELECT ON TABLE public.users TO cloud_file_worker",
    "GRANT SELECT, UPDATE ON TABLE public.encrypted_upload_operations TO cloud_file_worker",
    "GRANT SELECT, UPDATE ON TABLE public.encrypted_files TO cloud_file_worker",
    "GRANT SELECT, UPDATE ON TABLE public.file_deletions TO cloud_file_worker",
    "GRANT SELECT, UPDATE ON TABLE public.shared_files TO cloud_file_worker",
    "GRANT SELECT, UPDATE, DELETE ON TABLE public.shared_recipients TO cloud_file_worker",
    "GRANT SELECT ON TABLE public.shared_deletion_requests TO cloud_file_worker",
    "GRANT SELECT ON TABLE public.shared_deletion_approvals TO cloud_file_worker",
    "GRANT SELECT, UPDATE ON TABLE public.shared_file_deletions TO cloud_file_worker",
    "GRANT SELECT ON TABLE public.key_versions TO cloud_file_worker",
    "GRANT SELECT, INSERT ON TABLE public.audit_log TO cloud_file_worker",
    "GRANT USAGE ON SEQUENCE public.audit_log_id_seq TO cloud_file_worker",
]


def psql(sql):
    run(COMPOSE + ["exec", "-T", "files-db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "file_demo_admin", "-d", DATABASE],
        data=sql.encode())


def database():
    environment = os.environ | {
        "POSTGRES_USER": "file_demo_admin", "POSTGRES_PASSWORD": secret("pg_admin"), "POSTGRES_DB": DATABASE,
        "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "15432", "JWT_SECRET_KEY": secret("jwt"), "PUBLIC_ORIGIN": ORIGIN}
    run([sys.executable, "-m", "alembic", "upgrade", "head"], env=environment, cwd=ROOT / "backend")
    restricted = load("restricted_access", "restricted-access.py")
    tables = set(run(COMPOSE + ["exec", "-T", "files-db", "psql", "-U", "file_demo_admin", "-d", DATABASE, "-tAc",
                                "select tablename from pg_tables where schemaname='public'"]).stdout.decode().split())
    grants = [line.rstrip(";") for line in restricted.grant_sql(tables).splitlines() if "\\gexec" not in line]
    roles = []
    for role, password in (("cloud_app", secret("pg_app")), ("cloud_file_worker", secret("pg_worker"))):
        roles.append(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN "
                     f"CREATE ROLE {role} LOGIN PASSWORD '{password}'; END IF; END $$")
        roles += [f"GRANT CONNECT ON DATABASE {DATABASE} TO {role}", f"GRANT USAGE ON SCHEMA public TO {role}"]
    statements = roles + grants + ["GRANT USAGE ON SEQUENCE public.audit_log_id_seq TO cloud_app"] + WORKER_GRANTS
    psql(";\n".join(statements) + ";\n")


def storage():
    restricted = load("restricted_access", "restricted-access.py")
    policies = DIRECTORY / "minio-policies"
    policies.mkdir(exist_ok=True)
    (policies / "runtime.json").write_text(json.dumps(restricted.storage_policy()))
    bucket = restricted.BUCKET
    (policies / "deleter.json").write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:DeleteObject"], "Resource": [f"arn:aws:s3:::{bucket}/*"]}]}))
    (policies / "anchor-writer.json").write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:PutObjectRetention"],
         "Resource": [f"arn:aws:s3:::{ANCHOR_BUCKET}/ssi-demo/*",
                      f"arn:aws:s3:::{ANCHOR_BUCKET}/ssi-audit/*"]}]}))
    (policies / "anchor-reader.json").write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{ANCHOR_BUCKET}"],
         "Condition": {"StringLike": {"s3:prefix": ["ssi-demo/*", "ssi-audit/*"]}}},
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": [f"arn:aws:s3:::{ANCHOR_BUCKET}/ssi-demo/*",
                      f"arn:aws:s3:::{ANCHOR_BUCKET}/ssi-audit/*"]}]}))
    network = "perdeu-se-file-demo_internal"
    environment = os.environ | {"MC_HOST_local": f"https://file-demo-root:{secret('minio_root')}@minio:9000"}
    steps = [["mb", "--ignore-existing", "local/" + bucket], ["anonymous", "set", "none", "local/" + bucket],
             ["admin", "user", "add", "local", "cloud_app_storage", secret("minio_app")],
             ["admin", "user", "add", "local", "cloud_file_deleter", secret("minio_deleter")],
             ["admin", "policy", "create", "local", "file-demo-runtime", "/policies/runtime.json"],
             ["admin", "policy", "create", "local", "file-demo-deleter", "/policies/deleter.json"],
             ["mb", "--with-lock", "--ignore-existing", "local/" + ANCHOR_BUCKET],
             ["admin", "user", "add", "local", "cloud_audit_anchor", secret("minio_anchor")],
             ["admin", "user", "add", "local", "cloud_audit_confirm", secret("minio_anchor_confirm")],
             ["admin", "user", "add", "local", "cloud_audit_verifier", secret("minio_anchor_verifier")],
             ["admin", "policy", "create", "local", "file-demo-anchor-writer", "/policies/anchor-writer.json"],
             ["admin", "policy", "create", "local", "file-demo-anchor-reader", "/policies/anchor-reader.json"]]
    for step in steps:
        # --insecure for this one-off administration only; the application verifies the demo CA.
        run(["docker", "run", "--rm", "--network", network, "-e", "MC_HOST_local", "-v",
             f"{policies}:/policies:ro", MC_IMAGE, step[0], "--insecure", *step[1:]], env=environment)
    # Older demo runs attached this broader policy to the anchor writer.
    run(["docker", "run", "--rm", "--network", network, "-e", "MC_HOST_local", MC_IMAGE,
         "admin", "--insecure", "policy", "detach", "local", "file-demo-anchor",
         "--user", "cloud_audit_anchor"], env=environment, check=False)
    for policy, user in (("file-demo-runtime", "cloud_app_storage"), ("file-demo-deleter", "cloud_file_deleter"),
                         ("file-demo-anchor-writer", "cloud_audit_anchor"),
                         ("file-demo-anchor-reader", "cloud_audit_confirm"),
                         ("file-demo-anchor-reader", "cloud_audit_verifier")):
        run(["docker", "run", "--rm", "--network", network, "-e", "MC_HOST_local", MC_IMAGE, "admin", "--insecure",
             "policy", "attach", "local", policy, "--user", user], env=environment, check=False)


def write_oidc_bundle():
    """Demo CA + public CAs, so the backend can reach the issuer locally or through the public ngrok domain."""
    import certifi
    bundle = (DIRECTORY / "tls/ca.pem").read_text() + "\n" + Path(certifi.where()).read_text()
    (DIRECTORY / "tls/oidc-bundle.pem").write_text(bundle)


def up():
    if not (DIRECTORY / "compose.env").exists():
        raise SystemExit("Run 'prepare' first.")
    write_oidc_bundle()
    (DIRECTORY / "nginx.conf").write_text(NGINX)
    renewed = renew_tls_if_needed()
    run(COMPOSE + ["up", "-d", "--wait", "files-db"], timeout=600)
    run(COMPOSE + ["up", "-d", *(["--force-recreate"] if renewed else []), "files-minio", "files-openbao"],
        timeout=600)
    openbao()
    database()
    storage()
    run(COMPOSE + ["up", "-d", "--build", "--wait", "files-backend"], timeout=900)
    run(COMPOSE + ["up", "-d", "files-provisioner", "files-deleter", "files-ingress"], timeout=600)
    # Reload generated static-module routes and upstream addresses even when compose keeps nginx running.
    run(COMPOSE + ["restart", "files-ingress"], timeout=120)
    status()


def status():
    print(run(COMPOSE + ["ps", "--format", "{{.Service}}\t{{.State}}\t{{.Status}}"], check=False).stdout.decode())
    context = ssl.create_default_context(cafile=str(DIRECTORY / "tls/ca.pem"))
    for path in ("/", "/auth/session"):
        try:
            code = urllib.request.urlopen(LOCAL_ORIGIN + path, context=context, timeout=5).status
        except urllib.error.HTTPError as error:
            code = error.code
        except OSError:
            code = "unreachable"
        print(f"{LOCAL_ORIGIN}{path} -> {code}")


def session():
    environment = os.environ | {
        "POSTGRES_USER": "cloud_app", "POSTGRES_PASSWORD": secret("pg_app"), "POSTGRES_DB": DATABASE,
        "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "15432", "JWT_SECRET_KEY": secret("jwt"),
        "PUBLIC_ORIGIN": ORIGIN, "ALLOW_DEV_SESSION_TOOL": "1"}
    result = run([sys.executable, "-m", "scripts.dev_session"], env=environment, cwd=ROOT / "backend")
    print("Development-only synthetic session. Set the cookie '__Host-session' for https://localhost:18443 "
          "in the browser and send the CSRF value as the X-CSRF-Token header. Do not share these values.")
    print(result.stdout.decode())


OIDC_ENV_KEYS = ("OIDC_ENABLED", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET")
AUTH_CONTAINER = "perdeu-se-na-cloud-authentik-server-1"


def authentik(request):
    source = (ROOT / "infra/file-demo/authentik_client.py").read_text(encoding="utf-8")
    command = ["docker", "exec", "-i", AUTH_CONTAINER, "ak", "shell", "-c",
               "exec(compile(" + repr(source) + ', "ssi_file_demo", "exec"), {"__name__": "__main__"})']
    output = run(command, data=json.dumps(request).encode(), timeout=120).stdout.decode()
    for line in output.splitlines():
        if line.startswith("SSI_FILE_DEMO_RESULT="):
            return json.loads(line.partition("=")[2])
    raise SystemExit("FAILED: Authentik did not confirm the change.")


def set_backend_oidc(values):
    path = DIRECTORY / "backend.env"
    lines = [line for line in path.read_text().splitlines() if line.split("=", 1)[0] not in OIDC_ENV_KEYS]
    lines += [f"{key}={value}" for key, value in values.items()]
    path.write_text("\n".join(lines) + "\n")


def oidc():
    """Create a separate Authentik client for this demo; the shared login demo's client is untouched."""
    state_path = DIRECTORY / "oidc-state.json"
    if state_path.exists():
        raise SystemExit("The file-demo OIDC client already exists (oidc-state.json); use oidc-remove first.")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from datetime import datetime, timedelta, timezone

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SSI file demo OIDC signing")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=90)).sign(key, hashes.SHA256()))
    secrets_file = {"client_secret": secrets.token_hex(32),
                    "users": {"ssi-file-demo-user": secrets.token_urlsafe(18),
                              "ssi-file-demo-user-2": secrets.token_urlsafe(18)}}
    load("minio_tls", "minio-tls.py").write_exclusive(DIRECTORY / "oidc.json", json.dumps(secrets_file).encode())
    state = authentik({
        "action": "create", "origin": ORIGIN, "client_secret": secrets_file["client_secret"],
        "passwords": list(secrets_file["users"].values()),
        "oidc_certificate": certificate.public_bytes(serialization.Encoding.PEM).decode(),
        "oidc_private_key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()).decode()})
    state_path.write_text(json.dumps(state))
    set_backend_oidc({"OIDC_ENABLED": "true", "OIDC_ISSUER": ORIGIN + "/identity/application/o/ssi-file-demo/",
                      "OIDC_CLIENT_ID": "ssi-file-demo", "OIDC_CLIENT_SECRET": secrets_file["client_secret"]})
    (DIRECTORY / "nginx.conf").write_text(NGINX)
    run(COMPOSE + ["up", "-d", "--force-recreate", "--wait", "files-backend"], timeout=600)
    run(COMPOSE + ["up", "-d", "--force-recreate", "files-ingress"], timeout=300)
    print("PASS: separate Authentik client 'ssi-file-demo' with two synthetic users; login at "
          f"{ORIGIN}/auth/oidc/login. Passwords are in secrets/file-demo/oidc.json (not printed).")


def invite():
    """Print one single-use anonymous invitation (24 h) for the file demo."""
    values = dict(line.split("=", 1) for line in (DIRECTORY / "db.env").read_text().splitlines() if "=" in line)
    url = (f"postgresql+psycopg://{values['POSTGRES_USER']}:{values['POSTGRES_PASSWORD']}"
           f"@127.0.0.1:15432/{values['POSTGRES_DB']}")
    result = subprocess.run([sys.executable, "-m", "scripts.issue_invitation"], cwd=ROOT / "backend",
                            env={**os.environ, "INVITATION_DATABASE_URL": url}, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit("FAILED: invitation not created.")
    print("One-time invitation (valid 24 h, single use):")
    print(result.stdout.strip())


def add_user(suffix):
    """Add one SSO user 'ssi-file-demo-user-<suffix>' to the demo client; password saved in oidc.json only."""
    import re
    if not suffix or not re.fullmatch(r"[a-z0-9]{1,20}", suffix):
        raise SystemExit("Usage: python infra/file-demo.py add-user <suffix>  (lowercase letters/digits, e.g. 3 or benedita)")
    state_path, secrets_path = DIRECTORY / "oidc-state.json", DIRECTORY / "oidc.json"
    if not state_path.exists():
        raise SystemExit("Run 'oidc' first.")
    username, password = f"ssi-file-demo-user-{suffix}", secrets.token_urlsafe(18)
    state = json.loads(state_path.read_text())
    result = authentik({"action": "add-user", "state": state, "username": username, "password": password})
    state["user_ids"].append(result["user_id"])  # so 'oidc-remove' also removes this user
    state_path.write_text(json.dumps(state))
    stored = json.loads(secrets_path.read_text())
    stored["users"][username] = password
    secrets_path.write_text(json.dumps(stored))
    print(f"PASS: SSO user '{username}' created (non-admin, file demo only). "
          "Its password is in secrets/file-demo/oidc.json (not printed).")


def set_origin(origin):
    """Switch the whole demo (backend origin, Authentik issuer host, callbacks) to `origin`."""
    import re
    if origin != LOCAL_ORIGIN and not re.fullmatch(r"https://[a-z0-9-]+(\.[a-z0-9-]+)+", origin):
        raise SystemExit("Use a bare https origin such as https://name.ngrok-free.dev (no path, no trailing slash).")
    path = DIRECTORY / "compose.env"
    lines = [line for line in path.read_text().splitlines() if not line.startswith("FILE_DEMO_PUBLIC_ORIGIN=")]
    if origin != LOCAL_ORIGIN:
        lines.append(f"FILE_DEMO_PUBLIC_ORIGIN={origin}")
    path.write_text("\n".join(lines) + "\n")
    nginx = NGINX.replace(ORIGIN.split("://", 1)[1], origin.split("://", 1)[1]) if ORIGIN != origin else NGINX
    write_oidc_bundle()
    state_path = DIRECTORY / "oidc-state.json"
    if state_path.exists():
        origins = [LOCAL_ORIGIN] + ([origin] if origin != LOCAL_ORIGIN else [])
        authentik({"action": "set-redirects", "state": json.loads(state_path.read_text()), "origins": origins})
        values = {line.split("=", 1)[0]: line.split("=", 1)[1]
                  for line in (DIRECTORY / "backend.env").read_text().splitlines() if "=" in line}
        set_backend_oidc({key: values[key] for key in OIDC_ENV_KEYS if key in values}
                         | {"OIDC_ISSUER": origin + "/identity/application/o/ssi-file-demo/"})
    (DIRECTORY / "nginx.conf").write_text(nginx)
    run(COMPOSE + ["up", "-d", "--force-recreate", "--wait", "files-backend"], timeout=600)
    run(COMPOSE + ["up", "-d", "--force-recreate", "files-ingress"], timeout=300)
    print(f"Demo origin is now {origin}.")
    if origin != LOCAL_ORIGIN:
        print(f"Start the tunnel:  ngrok http {LOCAL_ORIGIN} --url={origin}")
        print("Everyone, including you, must use that URL (CSRF and OIDC checks use this origin).")
        print("Return to local-only mode with:  python infra/file-demo.py local")


def oidc_remove():
    state_path = DIRECTORY / "oidc-state.json"
    if not state_path.exists():
        raise SystemExit("No file-demo OIDC client recorded.")
    authentik({"action": "remove", "state": json.loads(state_path.read_text())})
    state_path.unlink()
    (DIRECTORY / "oidc.json").unlink(missing_ok=True)
    set_backend_oidc({})
    run(COMPOSE + ["up", "-d", "--force-recreate", "--wait", "files-backend"], timeout=600)
    print("Removed the file-demo Authentik client and its users.")


def login_test():
    """Drive the real OIDC login through the ingress for both synthetic users, then log out."""
    sys.path.insert(0, str(ROOT / "infra"))
    from shared_demo_login_test import login_test as run_login

    users = json.loads((DIRECTORY / "oidc.json").read_text())["users"]
    for username, password in users.items():
        result = run_login(DIRECTORY, origin=ORIGIN, account={"username": username, "password": password},
                           verify=str(DIRECTORY / "tls/ca.pem") if ORIGIN == LOCAL_ORIGIN else True)
        print(f"PASS {username}: OIDC login, session, CSRF denial, logout, revoked replay "
              f"(stages: {', '.join(result['identity_stages'])})")


# ---- demonstration scenarios ---------------------------------------------------------------------

def _backend_path():
    if str(ROOT / "backend") not in sys.path:
        sys.path.insert(0, str(ROOT / "backend"))


def scenario_envelopes():
    """Per-participant envelopes under one file KE, then cryptographic deletion of that KE."""
    _backend_path()
    from types import SimpleNamespace
    from uuid import uuid4
    from app.files.envelopes import EnvelopeProtection, RecipientEnvelope
    from app.kms import KmsUnavailable, TransitKms
    from app.kms_workloads import KeyDestroyer, KeyProvisioner

    endpoint, ca = "https://localhost:18200", DIRECTORY / "tls/ca.pem"
    file_id = uuid4()
    KeyProvisioner(endpoint=endpoint, ca_file=ca, token_provider=workload_session(DIRECTORY, "provisioner").get_token).ensure_key(file_id)
    print(f"1. Provisioner created the per-file KE for file {file_id}")
    runtime = TransitKms(endpoint=endpoint, ca_file=ca, token_provider=workload_session(DIRECTORY, "runtime").get_token)
    live = SimpleNamespace(assert_live=lambda lease: None)
    lease = SimpleNamespace(record=SimpleNamespace(identity=SimpleNamespace(file_id=file_id)))
    shares = [RecipientEnvelope(uuid4(), os.urandom(384), index) for index in (1, 2, 3)]
    protection = EnvelopeProtection(repository=live, kms=runtime)
    protected = protection.protect(lease, shares)
    print("2. Three participants' RSA-encrypted shares protected under the file KE (runtime identity)")
    for share in shares:
        ok = protection.unwrap(file_id, share.participant_id, share.share_index, protected[share.participant_id])
        print(f"   participant {share.share_index}: own envelope unwraps -> {ok == share.rsa_ciphertext}")
    a, b = shares[0], shares[1]
    try:
        protection.unwrap(file_id, b.participant_id, b.share_index, protected[a.participant_id])
        print("3. FAIL: participant 2 opened participant 1's envelope")
        raise SystemExit(1)
    except KmsUnavailable:
        print("3. Participant 1's envelope presented as participant 2's -> refused by OpenBao")
    KeyDestroyer(endpoint=endpoint, ca_file=ca, token_provider=workload_session(DIRECTORY, "deleter").get_token).destroy(file_id)
    print("4. Deleter destroyed the KE and confirmed it is absent")
    unreadable = 0
    for share in shares:
        try:
            protection.unwrap(file_id, share.participant_id, share.share_index, protected[share.participant_id])
        except KmsUnavailable:
            unreadable += 1
    print(f"5. After deletion, envelopes nobody can open any more: {unreadable}/3 -> "
          f"{'PASS' if unreadable == 3 else 'FAIL'} (cryptographic deletion)")


def scenario_worm():
    """Write-once checkpoint anchor: no overwrite, and not even the MinIO administrator can delete it."""
    _backend_path()
    import hashlib
    from datetime import datetime, timedelta, timezone
    from botocore.exceptions import ClientError
    from app.audit_checkpoints import CheckpointAlreadyStored, ObjectLockCheckpointStore
    from app.storage import create_s3_client

    endpoint, ca = "https://localhost:19090", str(DIRECTORY / "tls/ca.pem")
    writer = create_s3_client(endpoint=endpoint, access_key="cloud_audit_anchor", secret_key=secret("minio_anchor"),
                              ca_bundle=ca)
    store = ObjectLockCheckpointStore(client=writer, bucket=ANCHOR_BUCKET, retention_days=1)
    sequence = int(datetime.now(timezone.utc).timestamp())
    document = json.dumps({"chain_id": "ssi-demo", "sequence": sequence,
                           "head_hash": hashlib.sha256(b"demo").hexdigest()}).encode()
    name = store.put("ssi-demo", sequence, document)
    print(f"1. Anchor writer stored checkpoint {name} (COMPLIANCE retention, 1 day)")
    verifier = create_s3_client(
        endpoint=endpoint, access_key="cloud_audit_verifier",
        secret_key=secret("minio_anchor_verifier"), ca_bundle=ca,
    )
    read_store = ObjectLockCheckpointStore(client=verifier, bucket=ANCHOR_BUCKET, retention_days=1)
    if read_store.read(name) != document or read_store.list_sequence("ssi-demo", sequence) != [name]:
        print("2. FAIL: independent reader does not observe the exact checkpoint inventory")
        raise SystemExit(1)
    print("2. Read-only verifier confirms exact bytes and one-object sequence inventory")
    for label, action in (
        ("writer cannot read", lambda: writer.get_object(Bucket=ANCHOR_BUCKET, Key=name)),
        ("writer cannot list", lambda: writer.list_objects_v2(
            Bucket=ANCHOR_BUCKET, Prefix=f"ssi-demo/{sequence:012d}-")),
        ("reader cannot write", lambda: verifier.put_object(
            Bucket=ANCHOR_BUCKET, Key=f"ssi-demo/{sequence:012d}-unauthorized.json", Body=b"unauthorized")),
        ("reader cannot delete", lambda: verifier.delete_object(Bucket=ANCHOR_BUCKET, Key=name)),
    ):
        try:
            action()
            print(f"3. FAIL: {label}")
            raise SystemExit(1)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            if code not in {"AccessDenied", "Forbidden", "AllAccessDisabled"}:
                raise
            print(f"3. {label} -> refused")
    try:
        store.put("ssi-demo", sequence, document)
        print("4. FAIL: checkpoint overwritten")
    except CheckpointAlreadyStored:
        print("4. Writing the same checkpoint again -> refused (write-once)")
    admin = create_s3_client(endpoint=endpoint, access_key="file-demo-root", secret_key=secret("minio_root"),
                             ca_bundle=ca)
    version = admin.head_object(Bucket=ANCHOR_BUCKET, Key=name)["VersionId"]
    earlier = (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0)
    for label, action in (
        ("MinIO administrator deletes the locked version",
         lambda: admin.delete_object(Bucket=ANCHOR_BUCKET, Key=name, VersionId=version)),
        ("MinIO administrator deletes it with the governance bypass",
         lambda: admin.delete_object(Bucket=ANCHOR_BUCKET, Key=name, VersionId=version,
                                     BypassGovernanceRetention=True)),
        ("MinIO administrator shortens the retention",
         lambda: admin.put_object_retention(Bucket=ANCHOR_BUCKET, Key=name, VersionId=version,
                                            Retention={"Mode": "COMPLIANCE", "RetainUntilDate": earlier})),
    ):
        try:
            action()
            print(f"5. FAIL: {label} succeeded")
        except ClientError as error:
            print(f"5. {label} -> refused: {error.response.get('Error', {}).get('Message')}")
    original = admin.get_object(Bucket=ANCHOR_BUCKET, Key=name, VersionId=version)["Body"].read()
    print(f"6. Original checkpoint bytes still intact -> {original == document}")


SCENARIOS = {"envelopes": scenario_envelopes, "worm": scenario_worm}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["prepare", "up", "status", "session", "oidc", "oidc-remove", "login-test", "scenario", "public", "local", "add-user", "invite",
                                           "down",
                                           "destroy"])
    parser.add_argument("--yes", action="store_true", help="confirm destroy")
    parser.add_argument("name", nargs="?", help="scenario to run, or the public origin for 'public'")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "up":
        up()
    elif args.action == "public":
        set_origin(args.name or "")
    elif args.action == "local":
        set_origin(LOCAL_ORIGIN)
    elif args.action == "invite":
        invite()
    elif args.action == "add-user":
        add_user(args.name or "")
    elif args.action == "status":
        status()
    elif args.action == "session":
        session()
    elif args.action == "oidc":
        oidc()
    elif args.action == "oidc-remove":
        oidc_remove()
    elif args.action == "login-test":
        login_test()
    elif args.action == "scenario":
        if args.name not in SCENARIOS:
            raise SystemExit("Choose a scenario: " + ", ".join(sorted(SCENARIOS)))
        SCENARIOS[args.name]()
    elif args.action == "down":
        run(COMPOSE + ["stop"])
    elif args.action == "destroy":
        if not args.yes:
            raise SystemExit("destroy removes this demo's data and secrets; rerun with --yes.")
        if (DIRECTORY / "oidc-state.json").exists():
            raise SystemExit("Run 'oidc-remove' first so the Authentik client and users are removed too.")
        run(COMPOSE + ["down", "-v"])
        shutil.rmtree(DIRECTORY, ignore_errors=True)
        print("Removed the isolated file demo containers, volumes and secrets.")


if __name__ == "__main__":
    main()
