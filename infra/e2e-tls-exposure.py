"""T23 against the running local demo stack: TLS peer checks and listener exposure.

    python infra/e2e-tls-exposure.py

Reads only the public demo CA certificate (secrets/file-demo/tls/ca.pem); sends no credentials.
"""
import json
import socket
import ssl
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CA = ROOT / "secrets" / "file-demo" / "tls" / "ca.pem"
SERVICES = {"ingress": 18443, "openbao": 18200, "minio": 19090}
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


def handshake(port, *, hostname="localhost", cafile=CA):
    context = ssl.create_default_context(cafile=str(cafile) if cafile else None)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                return tls.version()
    except (ssl.SSLError, ssl.CertificateError, OSError) as error:
        return f"refused: {type(error).__name__}"


for name, port in SERVICES.items():
    version = handshake(port)
    ok(f"{name}:{port} accepts the demo CA and name localhost ({version})", version in ("TLSv1.2", "TLSv1.3"))
    ok(f"{name}:{port} is refused under a wrong hostname", handshake(port, hostname="wrong.example").startswith("refused"))
    ok(f"{name}:{port} is refused without the demo CA (system trust only)", handshake(port, cafile=None).startswith("refused"))

rows = subprocess.run(["docker", "ps", "--format", "{{json .}}"], capture_output=True, text=True, check=True).stdout
project, other = [], []
for line in rows.splitlines():
    info = json.loads(line)
    published = [p.strip() for p in info["Ports"].split(",") if "->" in p]
    exposed = [p for p in published if not p.startswith("127.0.0.1:")]
    (project if info["Names"].startswith("perdeu-se-") else other).append((info["Names"], published, exposed))
ok("every published port of the project containers is bound to 127.0.0.1 only",
   all(not exposed for _, _, exposed in project))
for name, _, exposed in other:
    if exposed:
        print(f"NOTE non-project container {name} is exposed on all interfaces: {', '.join(exposed)}")
print(f"\nT23 RESULT: {sum(checks)}/{len(checks)} checks passed")
