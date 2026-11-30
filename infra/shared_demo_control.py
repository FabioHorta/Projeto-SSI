"""Scoped Docker/IdP setup using protected stdin and explicit project selections."""

import json
from pathlib import Path
import subprocess
from shared_demo_config import nginx_config

SOURCE = Path(__file__).resolve().parents[1]
AUTH_CONTAINER = "perdeu-se-na-cloud-authentik-server-1"


def run(command, *, cwd=SOURCE, input=None, timeout=120):
    """Suppress child diagnostics: connection/serializer errors can contain credentials."""
    result = subprocess.run(
        command,
        input=input,
        cwd=cwd,
        capture_output=True,
        timeout=timeout,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode:
        for line in (result.stdout + result.stderr).splitlines():
            if line.startswith("SSI_DEMO_FAILED="):
                raise RuntimeError(line)
        raise RuntimeError("Scoped demo command failed; sensitive diagnostics withheld.")
    return result.stdout


def compose(directory, *arguments, timeout=180):
    return run(
        [
            "docker",
            "compose",
            "--env-file",
            str(directory / "compose.env"),
            "-f",
            str(SOURCE / "compose.shared-demo.yaml"),
            *arguments,
        ],
        timeout=timeout,
    )


def configure_identity(directory):
    """Create named new demo resources once; existing objects require recorded provenance."""
    state = directory / "identity.json"
    backend = dict(line.split("=", 1) for line in (directory / "backend.env").read_text().splitlines())
    payload = {"origin": backend["PUBLIC_ORIGIN"]}
    existing = state.exists()
    if existing:
        payload["existing"] = json.loads(state.read_text())
    else:
        account = json.loads((directory / "account.json").read_text())
        payload.update(client_secret=backend["OIDC_CLIENT_SECRET"], password=account["password"])
    for purpose in ("tls", "oidc"):
        payload[purpose + "_certificate"] = (directory / f"tls/{purpose}.pem").read_text()
        if not existing:
            payload[purpose + "_private_key"] = (directory / f"tls/{purpose}.key").read_text()
    source = (SOURCE / "infra/shared-demo/authentik_setup.py").read_text()
    output = run(
        [
            "docker",
            "exec",
            "-i",
            AUTH_CONTAINER,
            "ak",
            "shell",
            "-c",
            "exec(compile(" + repr(source) + ', "ssi_demo_setup", "exec"), {"__name__": "__main__"})',
        ],
        input=json.dumps(payload),
        timeout=60,
    )
    result = next(
        (json.loads(line.partition("=")[2]) for line in output.splitlines() if line.startswith("SSI_DEMO_RESULT=")),
        None,
    )
    if not result:
        raise RuntimeError("Demo identity transaction did not return a confirmed result.")
    if not existing:
        with state.open("x", encoding="utf-8") as stream:
            json.dump(result, stream)
    return result


def enable_identity_prefix(workspace, directory, proxy_ip=None):
    """Recreate only identity server/worker with existing secrets/volumes and reviewed prefix."""
    if not (directory / "identity.json").exists():
        raise RuntimeError("Identity/certificate preparation must succeed before changing routing.")
    import yaml

    environment = {"AUTHENTIK_WEB__PATH": "/identity/", "AUTHENTIK_LOG_LEVEL": "warning"}
    if proxy_ip:
        from ipaddress import ip_address

        ip_address(proxy_ip)
        environment["AUTHENTIK_LISTEN__TRUSTED_PROXY_CIDRS"] = f"{proxy_ip}/32,127.0.0.1/32,::1/128"
    override = directory / "auth-prefix.yaml"
    override.write_text(
        yaml.safe_dump(
            {"services": {name: {"environment": environment} for name in ("authentik-server", "authentik-worker")}}
        ),
        encoding="utf-8",
    )
    command = [
        "docker",
        "compose",
        "--project-directory",
        str(workspace),
        "--env-file",
        str(workspace / ".env"),
        "--env-file",
        str(workspace / ".env.auth"),
    ]
    for filename in ("compose.yaml", "compose.storage-tls.yaml", "compose.auth.yaml", "compose.kms.yaml"):
        command += ["-f", str(workspace / filename)]
    command += ["-f", str(override), "up", "-d", "--no-deps", "--wait", "authentik-server", "authentik-worker"]
    run(command, cwd=workspace, timeout=180)


def ingress_ip(directory):
    identifier = compose(directory, "ps", "-q", "demo-ingress").strip()
    info = json.loads(run(["docker", "inspect", identifier]))[0]
    return info["NetworkSettings"]["Networks"]["perdeu-se-na-cloud_identity"]["IPAddress"]


def rollback_identity(workspace, directory):
    """Restore the recorded previous certificate only if our demo certificate is still selected."""
    state = json.loads((directory / "identity.json").read_text())
    code = """
import json, sys
from django.apps import apps
from django.db import transaction
value = json.load(sys.stdin)
Brand = apps.get_model('authentik_brands', 'Brand')
with transaction.atomic():
    brand = Brand.objects.select_for_update().get(pk=value['brand_id'])
    current = str(brand.web_certificate_id) if brand.web_certificate_id else None
    if current not in (value['tls_certificate_id'], value['previous_certificate_id']):
        raise ValueError('Unrelated certificate selection preserved.')
    brand.web_certificate_id = value['previous_certificate_id']
    brand.save(update_fields=['web_certificate'])
print('SSI_DEMO_ROLLBACK_OK')
"""
    output = run(["docker", "exec", "-i", AUTH_CONTAINER, "ak", "shell", "-c", code], input=json.dumps(state))
    if "SSI_DEMO_ROLLBACK_OK" not in output:
        raise RuntimeError("Identity rollback is unconfirmed.")
    command = [
        "docker",
        "compose",
        "--project-directory",
        str(workspace),
        "--env-file",
        str(workspace / ".env"),
        "--env-file",
        str(workspace / ".env.auth"),
    ]
    for filename in ("compose.yaml", "compose.storage-tls.yaml", "compose.auth.yaml", "compose.kms.yaml"):
        command += ["-f", str(workspace / filename)]
    run(
        command + ["up", "-d", "--no-deps", "--wait", "authentik-server", "authentik-worker"],
        cwd=workspace,
        timeout=180,
    )


def validate_owned_container(directory, service):
    identifier = compose(directory, "ps", "-a", "-q", service).strip()
    if identifier:
        info = json.loads(run(["docker", "inspect", identifier]))[0]
        labels = info["Config"]["Labels"]
        if labels.get("com.docker.compose.project") != "perdeu-se-shared-demo":
            raise RuntimeError("Unexpected resource owner; no operation performed.")


def prepare_private(workspace, directory):
    """Build/start the isolated database and services; never start the public tunnel here."""
    for service in ("demo-db", "demo-backend", "demo-ingress"):
        validate_owned_container(directory, service)
    origin = json.loads((directory / "prepared.json").read_text())["origin"]
    (directory / "nginx.conf").write_text(nginx_config(origin), encoding="utf-8")
    compose(directory, "config", "--quiet")
    print("Building isolated authentication backend...", flush=True)
    compose(directory, "build", "demo-backend", timeout=400)
    print("Starting dedicated demonstration database...", flush=True)
    compose(directory, "up", "-d", "--wait", "demo-db")
    print("Applying isolated migrations and runtime grants...", flush=True)
    compose(directory, "--profile", "tools", "run", "--rm", "--no-deps", "-T", "demo-migrate")
    print("Preparing named OAuth client, non-admin account and certificate...", flush=True)
    configure_identity(directory)
    print("Applying identity prefix with existing identity data preserved...", flush=True)
    enable_identity_prefix(workspace, directory)
    compose(directory, "up", "-d", "--wait", "demo-backend", "demo-ingress")
    identifier = compose(directory, "ps", "-q", "demo-ingress").strip()
    info = json.loads(run(["docker", "inspect", identifier]))[0]
    proxy_ip = info["NetworkSettings"]["Networks"]["perdeu-se-shared-demo_web"]["IPAddress"]
    from ipaddress import ip_address

    if not ip_address(proxy_ip).is_private:
        raise RuntimeError("Unexpected ingress address; public startup refused.")
    runtime = dict(line.split("=", 1) for line in (directory / "backend.env").read_text().splitlines())
    runtime["DEMO_PROXY_IP"] = proxy_ip
    (directory / "backend.env").write_text("".join(f"{k}={v}\n" for k, v in runtime.items()), encoding="utf-8")
    compose(directory, "restart", "demo-backend")
    enable_identity_prefix(workspace, directory, ingress_ip(directory))
    compose(directory, "restart", "demo-ingress")
    return {"private_ready": True, "public_tunnel": False}
