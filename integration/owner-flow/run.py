"""Synthetic local browser/API/PostgreSQL/MinIO/Transit integration; no public deployment."""

import argparse
import importlib.util
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import socket
import re
import sysconfig
import shutil
from pathlib import Path
from uuid import uuid4, UUID


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ack-loopback-test", action="store_true", required=True)
    parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    work = root
    sys.path[:0] = [str(work / "infra"), str(work / "backend")]
    import shared_demo_material as material
    import httpx
    import psycopg
    from psycopg import sql
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    from datetime import datetime, timedelta, timezone
    from app.files.provision_grants import grant_statements

    python = sys._base_executable
    site = sysconfig.get_path("purelib")
    prefix = "ssi-owner-e2e-" + secrets.token_hex(5)
    private = root / ".tools" / prefix
    private.mkdir(parents=True, exist_ok=False)
    helper = material.helpers()
    helper.protect_directory(private)
    local_images = {}
    children = []
    network = None
    passwords = {name: secrets.token_hex(32) for name in ["admin", "app", "worker", "storage", "jwt"]}

    def run(args, *, data=None, env=None, cwd=root, timeout=120, check=True):
        try:
            result = subprocess.run(
                args,
                input=None if data is None else data.encode("utf-8"),
                capture_output=True,
                env=env,
                cwd=cwd,
                timeout=timeout,
            )
            result.stdout = result.stdout.decode("utf-8", errors="replace")
            result.stderr = result.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            print("Timed out test stage: " + repr(args[:3]), flush=True)
            raise
        if check and result.returncode:
            safe = result.stdout + result.stderr
            for secret in passwords.values():
                safe = safe.replace(secret, "[SYNTHETIC-REDACTED]")
            safe = re.sub(r"https://[^/\s@]+@", "https://[REDACTED]@", safe)
            if args[0] == "docker":
                print("Owned synthetic service diagnostic: " + safe[-1200:], flush=True)
            classes = re.findall(
                r"^((?:[A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*(?:Error|Exception)):",
                result.stderr,
                re.MULTILINE,
            )
            print("Failed owned command: " + repr(args[:3]) + "; classes=" + repr(classes), flush=True)
            raise RuntimeError("Owned test command failed: " + args[0])
        return result

    from owner_fixture_lifecycle import OwnedResources

    owned = OwnedResources(run, prefix)

    def container(label, image, ports, args=(), env=None, mounts=(), extra=()):
        name = prefix + "-" + label
        command = [
            "-d",
            "--network",
            network,
            "--network-alias",
            "file-" + label,
        ]
        for port in ports:
            command += ["-p", "127.0.0.1::" + str(port)]
        for source, target in mounts:
            command += ["--mount", f"type=bind,source={source},target={target},readonly"]
        for key in env or {}:
            command += ["--env", key]
        owned.launch(
            name,
            command + list(extra) + [local_images.get(image, image)] + list(args),
            env=os.environ.copy() | (env or {}),
        )
        state = json.loads(run(["docker", "inspect", name]).stdout)[0]
        return {p: int(state["NetworkSettings"]["Ports"][str(p) + "/tcp"][0]["HostPort"]) for p in ports}

    def wait(call):
        for _ in range(80):
            try:
                result = call()
                if result:
                    return result
            except Exception:
                pass
            time.sleep(0.5)
        raise RuntimeError("Owned test service did not become ready")

    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    try:
        for reference in (
            "perdeu-se-na-cloud/minio:RELEASE.2025-09-07T16-13-09Z",
            "perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z",
        ):
            info = json.loads(run(["docker", "image", "inspect", reference]).stdout)[0]
            local_images[reference] = info["Id"]
        network = prefix + "-network"
        owned.network = network
        run(["docker", "network", "create", "--label", "ssi.validation=" + prefix, network])
        tls = private / "tls"
        helper.protect_directory(tls)
        now = datetime.now(timezone.utc)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic owner integration CA")])
        ca = (
            x509.CertificateBuilder()
            .subject_name(issuer)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .sign(ca_key, hashes.SHA256())
        )
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in ["localhost", "file-storage", "file-kms"]]), False
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(ca_key, hashes.SHA256())
        )
        for name, data in [
            ("ca.pem", ca.public_bytes(serialization.Encoding.PEM)),
            ("public.crt", leaf.public_bytes(serialization.Encoding.PEM)),
            (
                "private.key",
                key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
                ),
            ),
        ]:
            helper.write_exclusive(tls / name, data)
        cert = str(tls / "ca.pem")
        context = ssl.create_default_context(cafile=cert)
        pg = container(
            "db",
            "postgres:17-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7",
            [5432],
            env={
                "POSTGRES_USER": "ci_runner",
                "POSTGRES_PASSWORD": passwords["admin"],
                "POSTGRES_DB": "owner_flow_test",
            },
            extra=["--tmpfs", "/var/lib/postgresql/data:rw"],
        )
        wait(
            lambda: (
                run(
                    ["docker", "exec", prefix + "-db", "pg_isready", "-U", "ci_runner", "-d", "owner_flow_test"],
                    check=False,
                ).returncode
                == 0
            )
        )
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("POSTGRES_", "MINIO_", "KMS_", "OIDC_", "JWT_", "BACKEND_", "AWS_"))
        }
        env.update(
            POSTGRES_USER="ci_runner",
            POSTGRES_PASSWORD=passwords["admin"],
            POSTGRES_DB="owner_flow_test",
            POSTGRES_HOST="127.0.0.1",
            POSTGRES_PORT=str(pg[5432]),
            JWT_SECRET_KEY=passwords["jwt"],
            PUBLIC_ORIGIN="http://localhost:18881",
            ALLOW_PASSWORD_PROTOTYPE="false",
            PGCONNECT_TIMEOUT="5",
            PYTHONPATH=site,
        )
        print("Test stage: isolated migration (IPv4 loopback, bounded connection timeout)", flush=True)
        run([python, "-m", "alembic", "upgrade", "head"], env=env, cwd=work / "backend")
        with psycopg.connect(
            host="localhost",
            port=pg[5432],
            dbname="owner_flow_test",
            user="ci_runner",
            password=passwords["admin"],
            connect_timeout=10,
        ) as db:
            for role, pw in [("cloud_app", passwords["app"]), ("cloud_file_provisioner", passwords["worker"])]:
                db.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(pw)))
            db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            db.execute("GRANT USAGE ON SCHEMA public TO cloud_app")
            for table, grants in {
                "users": "SELECT,INSERT,UPDATE",
                "auth_sessions": "SELECT,INSERT,UPDATE,DELETE",
                "audit_log": "SELECT,INSERT",
                "encrypted_files": "SELECT,INSERT,UPDATE",
                "encrypted_upload_operations": "SELECT,INSERT,UPDATE",
                "key_versions": "SELECT,INSERT",
                "registration_challenges": "SELECT,INSERT,UPDATE,DELETE",
                "oidc_states": "SELECT,INSERT,UPDATE,DELETE",
            }.items():
                db.execute(sql.SQL("GRANT " + grants + " ON {} TO cloud_app").format(sql.Identifier(table)))
            db.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO cloud_app")
            for statement in grant_statements():
                db.execute(statement)
        print("Test stage: isolated storage", flush=True)
        storage = container(
            "storage",
            "perdeu-se-na-cloud/minio:RELEASE.2025-09-07T16-13-09Z",
            [9000],
            args=["--certs-dir", "/certs", "server", "/data", "--address", ":9000", "--console-address", ":9001"],
            env={"MINIO_ROOT_USER": "owner_test_admin", "MINIO_ROOT_PASSWORD": passwords["admin"]},
            mounts=[(tls, "/certs")],
            extra=["--tmpfs", "/data:rw,uid=10001,gid=10001"],
        )
        storage_endpoint = "https://localhost:" + str(storage[9000])
        with httpx.Client(verify=context, trust_env=False) as probe:
            wait(lambda: probe.get(storage_endpoint + "/minio/health/live").status_code == 200)

        def mc(arguments, payload="", add=False):
            script = 'read -r admin_secret; read -r runtime_secret; mc alias set owner https://file-storage:9000 owner_test_admin "$admin_secret" --api S3v4 >/dev/null || exit 1; '
            script += (
                'exec mc --json admin user add owner cloud_app_storage "$runtime_secret"'
                if add
                else 'exec mc --json "$@"'
            )
            return owned.launch(
                prefix + "-mc-" + secrets.token_hex(3),
                [
                    "--rm",
                    "-i",
                    "--network",
                    network,
                    "--mount",
                    f"type=bind,source={tls / 'ca.pem'},target=/root/.mc/certs/CAs/owner.pem,readonly",
                    "--entrypoint",
                    "/bin/sh",
                    local_images["perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z"],
                    "-c",
                    script,
                    "sh",
                ]
                + arguments,
                data=passwords["admin"] + "\n" + passwords["storage"] + "\n" + payload,
            )

        mc(["mb", "owner/cloud-ciphertext"])
        mc([], add=True)
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": ["arn:aws:s3:::cloud-ciphertext"]},
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": ["arn:aws:s3:::cloud-ciphertext/*"],
                },
            ],
        }
        mc(["admin", "policy", "create", "owner", "cloud-owner-runtime", "/dev/stdin"], json.dumps(policy))
        mc(["admin", "policy", "attach", "owner", "cloud-owner-runtime", "--user", "cloud_app_storage"])
        config = 'ui=false\ndisable_mlock=true\napi_addr="https://file-kms:8200"\ncluster_addr="https://file-kms:8201"\nstorage "raft" { path="/openbao/data" node_id="owner-test" }\nlistener "tcp" { address="0.0.0.0:8200" tls_cert_file="/tls/public.crt" tls_key_file="/tls/private.key" tls_min_version="tls12" }\n'
        helper.write_exclusive(private / "bao.hcl", config.encode())
        print("Test stage: isolated KMS", flush=True)
        kms = container(
            "kms",
            "quay.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9",
            [8200],
            args=["bao", "server", "-config=/config/bao.hcl"],
            env={"SKIP_SETCAP": "true", "SKIP_CHOWN": "true"},
            mounts=[(tls, "/tls"), (private / "bao.hcl", "/config/bao.hcl")],
            extra=["--user", "100:1000", "--tmpfs", "/openbao/data:rw,uid=100,gid=1000"],
        )
        kms_endpoint = "https://localhost:" + str(kms[8200])
        client = httpx.Client(base_url=kms_endpoint, verify=context, trust_env=False, timeout=15)
        wait(lambda: client.get("/v1/sys/init").status_code == 200)
        response = client.post("/v1/sys/init", json={"secret_shares": 3, "secret_threshold": 2})
        response.raise_for_status()
        initial = response.json()
        for share in initial["keys"][:2]:
            client.post("/v1/sys/unseal", json={"key": share}).raise_for_status()
        client.headers["X-Vault-Token"] = initial["root_token"]
        client.post("/v1/sys/mounts/transit", json={"type": "transit"}).raise_for_status()
        client.post("/v1/sys/auth/kms-workloads", json={"type": "approle"}).raise_for_status()
        workloads = load("owner_test_workloads", work / "infra/kms-workloads.py")
        profiles = {}
        for role in ["runtime", "provisioner"]:
            client.put(
                "/v1/sys/policies/acl/cloud-kms-" + role, json={"policy": workloads.policy(role)}
            ).raise_for_status()
            client.post("/v1/auth/kms-workloads/role/" + role, json=workloads.role_config(role)).raise_for_status()
            rid = client.get("/v1/auth/kms-workloads/role/" + role + "/role-id").json()["data"]["role_id"]
            sid = client.post("/v1/auth/kms-workloads/role/" + role + "/secret-id", json={}).json()["data"]
            profiles[role] = {
                "role_id": rid,
                "secret_id": sid["secret_id"],
                "secret_id_accessor": sid["secret_id_accessor"],
                "policy": "cloud-kms-" + role,
                "max_ttl": 3600 if role == "runtime" else 900,
            }
        helper.write_exclusive(private / "runtime.json", json.dumps(profiles["runtime"]).encode())
        worker_config = {
            "database_url": f"postgresql+psycopg://cloud_file_provisioner:{passwords['worker']}@127.0.0.1:{pg[5432]}/owner_flow_test",
            "kms_endpoint": kms_endpoint,
            "ca_file": cert,
            "role_id": profiles["provisioner"]["role_id"],
            "secret_id": profiles["provisioner"]["secret_id"],
        }
        helper.write_exclusive(private / "worker.json", json.dumps(worker_config).encode())
        # The supervisor alone handles bootstrap credentials; the backend receives only runtime settings.
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        origin = "http://localhost:" + str(port)
        env.update(
            POSTGRES_USER="cloud_app",
            POSTGRES_PASSWORD=passwords["app"],
            PUBLIC_ORIGIN=origin,
            FILE_SERVICE_ENABLED="true",
            MINIO_ENDPOINT=storage_endpoint,
            MINIO_BUCKET="cloud-ciphertext",
            MINIO_ACCESS_KEY="cloud_app_storage",
            MINIO_SECRET_KEY=passwords["storage"],
            MINIO_CA_BUNDLE=cert,
            KMS_ENDPOINT=kms_endpoint,
            KMS_CA_FILE=cert,
            KMS_RUNTIME_PROFILE=str(private / "runtime.json"),
            UPLOAD_LEASE_SECONDS="120",
            UPLOAD_MAX_PENDING="3",
            UPLOAD_MAX_ACTIVE="20",
            OIDC_ENABLED="false",
            PYTHONPATH=str(work / "backend") + os.pathsep + site,
        )
        os.environ.update({k: v for k, v in env.items() if k.startswith(("POSTGRES_", "PUBLIC_ORIGIN", "JWT_"))})
        from app.models import User, AuthType
        from app.auth.sessions import create_session

        engine = create_engine(
            f"postgresql+psycopg://ci_runner:{passwords['admin']}@127.0.0.1:{pg[5432]}/owner_flow_test"
        )
        with Session(engine) as db:
            user = User(
                id=uuid4(), auth_type=AuthType.SSO, sso_issuer="https://synthetic.invalid/", sso_subject=uuid4().hex
            )
            db.add(user)
            db.commit()
            token, _ = create_session(db, user, auth_method="oidc")
        with Session(engine) as db:
            other = User(
                id=uuid4(), auth_type=AuthType.SSO, sso_issuer="https://synthetic.invalid/", sso_subject=uuid4().hex
            )
            db.add(other)
            db.commit()
            other_token, _ = create_session(db, other, auth_method="oidc")
        engine.dispose()
        helper.write_exclusive(
            private / "browser.json",
            json.dumps(
                {
                    "origin": origin,
                    "cookie": token,
                    "other_cookie": other_token,
                    "password": secrets.token_urlsafe(24),
                    "plaintext": "Synthetic complete owner browser file. " + uuid4().hex,
                }
            ).encode(),
        )
        clean = {
            k: v
            for k, v in env.items()
            if not k.startswith(("MINIO_", "KMS_", "JWT_", "POSTGRES_", "FILE_", "UPLOAD_"))
        }
        children.append(
            subprocess.Popen(
                [python, "-m", "app.files.provision_worker", "--settings", str(private / "worker.json")],
                env=clean,
                cwd=work / "backend",
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        server_env = env.copy()
        server_env["PYTHONPATH"] = (
            str(root / "integration/owner-flow") + os.pathsep + str(work / "backend") + os.pathsep + site
        )
        children.append(
            subprocess.Popen(
                [
                    python,
                    "-m",
                    "uvicorn",
                    "server:app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--no-access-log",
                    "--no-proxy-headers",
                ],
                env=server_env,
                cwd=root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        with httpx.Client(trust_env=False) as probe:
            wait(lambda: probe.get(origin).status_code == 200)
        print("Test stage: browser owner flow", flush=True)
        result = run(
            ["node", str(root / "integration/owner-flow/browser.cjs"), str(private / "browser.json")],
            timeout=150,
            check=False,
        )
        print(result.stdout.strip() or "Browser test did not complete; no private diagnostics printed.")
        if result.returncode:
            raise RuntimeError("Owner browser flow failed")
        observation = next(json.loads(line) for line in result.stdout.splitlines() if line.startswith("{"))
        file_id = UUID(observation["file_id"])
        with psycopg.connect(
            host="127.0.0.1",
            port=pg[5432],
            dbname="owner_flow_test",
            user="ci_runner",
            password=passwords["admin"],
            connect_timeout=5,
        ) as db:
            audit_count = db.execute(
                "SELECT count(*) FROM audit_log WHERE resource_id=%s AND action='file.upload.completed'", (file_id,)
            ).fetchone()[0]
            operation_count = db.execute(
                "SELECT count(*) FROM encrypted_upload_operations WHERE file_id=%s AND status='completed'", (file_id,)
            ).fetchone()[0]
            if audit_count != 1 or operation_count != 1:
                raise RuntimeError("Audited activation did not produce one completed operation/event")
        print("Audited activation: one completed operation and one upload success event.")
        print(
            "Real PostgreSQL/MinIO/Transit owner flow passed; browser-to-app leg was loopback HTTP test-only, not staged HTTPS/OIDC."
        )
    except Exception as error:
        print("Owner integration failed: " + type(error).__name__ + "; private diagnostics withheld.")
        sys.exitcode = 1
    finally:
        failures = []
        for child in reversed(children):
            try:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
            except Exception:
                failures.append("owned-child")
        failures.extend(owned.cleanup())
        if (
            not failures
            and private.resolve().parent == (root / ".tools").resolve()
            and private.name == prefix
            and not private.is_symlink()
        ):
            shutil.rmtree(private)
            print("Owned temporary services/material removed; original project services preserved.")
        else:
            print("Some owned cleanup is unconfirmed; inspect labels and the protected test folder before retrying.")
            sys.exitcode = 1
    if getattr(sys, "exitcode", 0):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
