"""One command for the main project stack (compose.yaml), with the right env files and profiles.

    python infra/stack.py up                 # docker compose ... up -d
    python infra/stack.py ps | down | logs <service> | config --quiet | <any docker compose args>

It always uses .env, and adds .env.auth with the `auth` profile when infra/setup-auth.py prepared it,
and the `kms` profile when OpenBao TLS material exists (infra/openbao.py). The backend container stays
opt-in: pass --profile backend explicitly. Nothing is printed beyond Docker's own output.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def command(arguments):
    if not (ROOT / ".env").is_file():
        raise SystemExit("Missing .env: run python infra/setup-local.py first.")
    args = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(ROOT / ".env")]
    if (ROOT / ".env.auth").is_file():
        args += ["--env-file", str(ROOT / ".env.auth"), "--profile", "auth"]
    if (ROOT / "secrets/openbao/tls/ca.pem").is_file():
        args += ["--profile", "kms"]
    args += ["-f", str(ROOT / "compose.yaml")]
    if arguments[:1] == ["up"] and "-d" not in arguments and "--detach" not in arguments:
        arguments = ["up", "-d", *arguments[1:]]
    return args + arguments


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    return subprocess.run(command(argv), cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
