"""One command to run the whole application on a fresh machine, generating every secret locally.

    python demo.py          # set up (first time) and start; prints the URL and test accounts
    python demo.py stop     # stop everything, keep data
    python demo.py reset    # remove the demo containers, volumes and generated secrets
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SECRETS = ROOT / "secrets" / "file-demo"
AUTH_COMPOSE = ["docker", "compose", "--env-file", ".env", "--env-file", ".env.auth", "--profile", "auth"]


def step(text):
    print(f"\n==> {text}", flush=True)


def run(command, **kwargs):
    """Run a step and stop with a clear message if it fails, instead of continuing half set up."""
    # The file demo reaches Authentik through its ingress under /identity/ (OIDC issuer path).
    kwargs.setdefault("env", {**os.environ, "AUTHENTIK_WEB__PATH": "/identity/"})
    result = subprocess.run(command, cwd=ROOT, **kwargs)
    if result.returncode != 0:
        sys.exit(f"\nFAILED: {' '.join(map(str, command))} (exit {result.returncode}). Fix the error above and run again.")


def file_demo(*args):
    run([sys.executable, "infra/file-demo.py", *args])


def check_requirements():
    if sys.version_info < (3, 12):
        sys.exit(f"FAILED: Python 3.12 or newer is required (found {sys.version.split()[0]}).")
    if shutil.which("docker") is None:
        sys.exit("FAILED: Docker is not installed. Install Docker Desktop and start it.")
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        sys.exit("FAILED: Docker is installed but not running. Start Docker Desktop and run again.")


VENV = ROOT / ".venv"
VENV_PYTHON = VENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
REQUIREMENTS = ["backend/requirements.txt", "backend/requirements-storage.txt", "requirements-ci.txt"]


def ensure_venv():
    """Database migrations run on the host, so the backend packages must be installed; a local venv keeps them
    out of the system Python. Re-runs this script inside the venv."""
    if Path(sys.prefix).resolve() == VENV.resolve():
        return
    if not VENV_PYTHON.exists():
        step("Creating .venv with the backend packages (first run only)")
        run([sys.executable, "-m", "venv", str(VENV)])
    marker = VENV / ".demo-requirements"
    wanted = "".join((ROOT / r).read_text(encoding="utf-8") for r in REQUIREMENTS)
    if not marker.exists() or marker.read_text(encoding="utf-8") != wanted:
        run([str(VENV_PYTHON), "-m", "pip", "install", "-q", *sum((["-r", r] for r in REQUIREMENTS), [])])
        marker.write_text(wanted, encoding="utf-8")
    sys.exit(subprocess.run([str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]], cwd=ROOT).returncode)


def wait_for_authentik(seconds=300):
    """Authentik creates its default login flows on first boot; the SSO client can only be added after that."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        probe = subprocess.run(["docker", "exec", "perdeu-se-na-cloud-authentik-server-1", "ak", "shell", "-c",
                                "from authentik.flows.models import Flow; print(Flow.objects.count())"],
                               capture_output=True, text=True)
        if probe.returncode == 0 and probe.stdout.strip().splitlines()[-1:] and int(probe.stdout.strip().splitlines()[-1]) > 0:
            return
        time.sleep(5)
    sys.exit("FAILED: Authentik did not finish its first start in time. Run `python demo.py` again.")


def start():
    check_requirements()
    ensure_venv()
    step("Local secrets (generated once on this machine, never shared)")
    if not (ROOT / ".env").exists():
        run([sys.executable, "infra/setup-local.py"])
    if not (ROOT / ".env.auth").exists():
        run([sys.executable, "infra/setup-auth.py"])

    step("Starting Authentik (SSO login). The first start downloads images and can take several minutes")
    run(AUTH_COMPOSE + ["up", "-d", "--wait"])
    wait_for_authentik()

    step("Starting the application (PostgreSQL, MinIO, OpenBao, backend, workers, HTTPS ingress)")
    if not SECRETS.exists():
        file_demo("prepare")
    file_demo("up")
    # nginx resolves Authentik's address once at start; refresh it in case Authentik was just recreated.
    run(["docker", "restart", "perdeu-se-file-demo-files-ingress-1"], capture_output=True)
    if not (SECRETS / "oidc-state.json").exists():
        step("Creating the SSO client and two synthetic test users")
        file_demo("oidc")

    users = json.loads((SECRETS / "oidc.json").read_text(encoding="utf-8"))["users"]
    first_two = list(users.items())[:2]
    print("\n" + "=" * 72)
    print("READY: https://localhost:18443")
    print("\nTrust this certificate authority in a separate browser profile (do not install it system-wide):")
    print(f"  {SECRETS / 'tls' / 'ca.pem'}")
    print("\nTest accounts (Sign in with SSO):")
    for name, password in first_two:
        print(f"  {name}  /  {password}")
    print("\nPseudonymous account: run `python infra/file-demo.py invite` for a one-time invitation.")
    print("Stop: python demo.py stop    Remove everything: python demo.py reset")
    print("=" * 72)


def stop():
    file_demo("down")
    run(AUTH_COMPOSE + ["stop"])


def reset():
    if SECRETS.exists():
        file_demo("destroy", "--yes")
    run(AUTH_COMPOSE + ["down"])


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "start"
    actions = {"start": start, "stop": stop, "reset": reset}
    if action not in actions:
        sys.exit(__doc__)
    actions[action]()
