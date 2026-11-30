"""Run every automated check and save sanitised results as validation evidence for Deliverable 4.

    .tools/ci-tests/Scripts/python.exe infra/collect-evidence.py            # all suites
    ... infra/collect-evidence.py --skip-e2e --skip-demo                     # quicker subset

Writes docs/deliverables/04-validation-plan/evidence/<date>/: one .txt per suite plus INDEX.md with
commit, date, environment, exact command and PASS/FAIL. Uses only synthetic data: a disposable
PostgreSQL (port 25432, removed afterwards) and the isolated file demo. Never touches the project
OpenBao or the shared login demo. Output is sanitised (home path, secret-looking assignments).
"""

import os
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
PG_NAME, PG_PORT = "ssi-evidence-postgres", "25432"
PG_URL = f"postgresql+psycopg://ci_runner:ci-test-password@127.0.0.1:{PG_PORT}/cloud_files_test"
CI_ENV = {  # the same synthetic values as .github/workflows/code-quality.yml
    "POSTGRES_DB": "cloud_files_test", "POSTGRES_USER": "ci_runner", "POSTGRES_PASSWORD": "ci-test-password",
    "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": PG_PORT, "TEST_DATABASE_URL": PG_URL,
    "JWT_SECRET_KEY": "ci-test-only-ci-test-only-ci-test-only-ci-test-only",
    "PUBLIC_ORIGIN": "https://testserver", "ALLOW_PASSWORD_PROTOTYPE": "true",
}
SECRET = re.compile(r"(?i)((?:password|secret|token|key|cookie|authorization)[\w-]*\s*[=:]\s*)\S+")


def suites(args):
    backend = {**CI_ENV}
    found = [
        ("backend", "Backend unit/integration tests (pytest, disposable PostgreSQL)",
         [PY, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"], ROOT / "backend", backend),
        ("infra", "Infrastructure tests (unittest)",
         [PY, "-m", "unittest", "discover", "-s", "infra", "-p", "test_*.py"], ROOT, {}),
        ("security", "Security gate tests (unittest)",
         [PY, "-m", "unittest", "discover", "-s", "security", "-p", "test_*.py"], ROOT, {}),
        ("quality-gate", "Repository quality gate", [PY, "security/check_quality.py"], ROOT, {}),
        ("frontend", "Frontend and browser-crypto tests (node --test)", ["node", "--test"], ROOT / "frontend", {}),
        ("crypto-gate", "Crypto contract gate tests", ["node", "--test", "security/test_crypto_gate.mjs"], ROOT, {}),
    ]
    if "--skip-e2e" not in args:
        found.append(("e2e", "End-to-end owner flow against real PostgreSQL, MinIO (TLS) and OpenBao",
                      [PY, "infra/e2e-owner-flow.py"], ROOT, {"PYTHONPATH": str(ROOT / "backend")}))
    if "--skip-demo" not in args:
        demo = [PY, "infra/file-demo.py"]
        found += [
            ("demo-login", "Isolated file demo: OIDC login, CSRF, logout, revoked-session replay",
             demo + ["login-test"], ROOT, {}),
            ("demo-envelopes", "Isolated file demo: per-participant envelopes and cryptographic deletion",
             demo + ["scenario", "envelopes"], ROOT, {}),
            ("demo-worm", "Isolated file demo: WORM audit-checkpoint anchor refuses rewrite/deletion",
             demo + ["scenario", "worm"], ROOT, {}),
        ]
    return found


def sanitise(text):
    text = text.replace(str(Path.home()), "~").replace(str(Path.home()).replace("\\", "/"), "~")
    return SECRET.sub(lambda m: m.group(1) + "[redacted]", text)


def outcome(name, code, text):
    if code:
        return "FAIL"
    if name == "e2e":
        m = re.search(r"E2E RESULT: (\d+)/(\d+)", text)
        return f"PASS ({m.group(1)}/{m.group(2)} checks)" if m and m.group(1) == m.group(2) else "FAIL"
    if m := re.search(r"(\d+) passed", text):
        return f"PASS ({m.group(1)} tests)"
    if m := re.search(r"Ran (\d+) tests?", text):
        return f"PASS ({m.group(1)} tests)"
    if m := re.search(r"(?:#|ℹ) pass (\d+)", text):
        return f"PASS ({m.group(1)} tests)"
    return "PASS"


def postgres(start):
    subprocess.run(["docker", "rm", "-f", PG_NAME], capture_output=True)
    if not start:
        return
    subprocess.run(["docker", "run", "-d", "--name", PG_NAME, "-p", f"127.0.0.1:{PG_PORT}:5432",
                    "-e", "POSTGRES_DB=cloud_files_test", "-e", "POSTGRES_USER=ci_runner",
                    "-e", "POSTGRES_PASSWORD=ci-test-password", "postgres:17-bookworm"],
                   check=True, capture_output=True)
    for _ in range(60):
        if subprocess.run(["docker", "exec", PG_NAME, "pg_isready", "-U", "ci_runner", "-d", "cloud_files_test"],
                          capture_output=True).returncode == 0:
            return
        time.sleep(1)
    raise SystemExit("Disposable PostgreSQL did not become ready.")


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def main(args):
    now = datetime.now(timezone.utc)
    folder = ROOT / "docs/deliverables/04-validation-plan/evidence" / now.strftime("%Y-%m-%d")
    folder.mkdir(parents=True, exist_ok=True)
    commit, dirty = git("rev-parse", "--short", "HEAD"), bool(git("status", "--porcelain", "--untracked-files=no"))
    node = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
    rows = []
    postgres(True)
    try:
        for name, label, command, cwd, extra in suites(args):
            print(f"running {name} ...", flush=True)
            started = time.monotonic()
            result = subprocess.run(command, cwd=cwd, env={**os.environ, **extra, "PYTHONIOENCODING": "utf-8"},
                                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
            text = sanitise(result.stdout + result.stderr)
            status = outcome(name, result.returncode, text)
            shown = " ".join(Path(c).name if c == PY else c for c in command)
            (folder / f"{name}.txt").write_text(
                f"# {label}\n# commit {commit}{' (uncommitted changes)' if dirty else ''}, {now:%Y-%m-%d %H:%M} UTC\n"
                f"# command (from {cwd.relative_to(ROOT).as_posix() or '.'}): {shown}\n# exit code {result.returncode}"
                f"\n\n{text}", encoding="utf-8")
            rows.append((name, label, shown, status, time.monotonic() - started))
            print(f"  {status}")
    finally:
        postgres(False)
    index = [
        f"# Automated validation evidence, {now:%Y-%m-%d}", "",
        "Generated by `infra/collect-evidence.py`. Synthetic data only; outputs are sanitised. "
        "Deliverable 4 cites these files by name as the execution record of the corresponding scenarios.", "",
        f"- **Commit:** `{commit}`{' with uncommitted changes' if dirty else ''}",
        f"- **Date (UTC):** {now:%Y-%m-%d %H:%M}",
        f"- **Environment:** {platform.system()} {platform.release()}, Python {platform.python_version()}, "
        f"Node {node}, PostgreSQL 17 (disposable), Docker services of the isolated file demo",
        "", "| Suite | What it checks | Command | Result | Duration | Log |", "| --- | --- | --- | --- | --- | --- |",
    ]
    index += [f"| {n} | {label} | `{c}` | {s} | {d:.0f} s | [{n}.txt]({n}.txt) |" for n, label, c, s, d in rows]
    index += ["", "A PASS here means the automated suite passed in this environment. It does not by itself mark "
              "a Deliverable 4 scenario as PASS: the scenario owner maps each result to the requirement and "
              "records the human review."]
    (folder / "INDEX.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"\nEvidence written to {folder.relative_to(ROOT).as_posix()}/INDEX.md")
    return 1 if any(not r[3].startswith("PASS") for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
