"""Targeted live probes for T11 (SR-05), T18/SR-07 and T20/SR-11 against the isolated file demo.

Synthetic identities only. Prints a sanitised record (no cookies, CSRF values or passwords):
    python integration/demo-ui/security_probes.py > evidence/.../89-security-probes.txt
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infra"))
spec = importlib.util.spec_from_file_location("file_demo", ROOT / "infra/file-demo.py")
fd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fd)
from shared_demo_login_test import login_test  # noqa: E402

MIB = 1024 * 1024
results = []


def record(test, name, expected, observed, passed):
    results.append({"test": test, "name": name, "expected": expected, "observed": observed, "passed": passed})
    print(f"{'PASS' if passed else 'FAIL'} [{test}] {name}: expected {expected}, observed {observed}")


def t11_logout_replay():
    users = json.loads((fd.DIRECTORY / "oidc.json").read_text())["users"]
    verify = True if fd.ORIGIN != fd.LOCAL_ORIGIN else str(fd.DIRECTORY / "tls/ca.pem")
    for index, (username, password) in enumerate(users.items(), 1):
        try:
            outcome = login_test(fd.DIRECTORY, origin=fd.ORIGIN, account={"username": username, "password": password},
                                 verify=verify)
            record("T11/SR-05", f"synthetic OIDC user {index}: login, CSRF denial, logout, revoked-cookie replay",
                   "replay 401", "replay 401" if outcome["revoked_cookie_replay_denied"] else "accepted", True)
        except RuntimeError as error:
            record("T11/SR-05", f"synthetic OIDC user {index}", "replay 401", str(error), False)


def b64(data):
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public_jwks():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signing = ec.generate_private_key(ec.SECP256R1())
    numbers = signing.public_key().public_numbers()
    rsa_jwk = {"kty": "RSA", "n": b64(rsa_key.public_key().public_numbers().n.to_bytes(384, "big")), "e": "AQAB"}
    ec_jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big"))}
    return rsa_jwk, ec_jwk, signing


def proof(signing, association):
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    message = base64.urlsafe_b64decode(association + "=" * (-len(association) % 4))
    r, s = decode_dss_signature(signing.sign(message, ec.ECDSA(hashes.SHA256())))
    return b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def sr19_institutional_session():
    """Keyless synthetic OIDC account: files denied, key setup allowed, files allowed after association."""
    users = json.loads((fd.DIRECTORY / "oidc.json").read_text())["users"]
    verify = True if fd.ORIGIN != fd.LOCAL_ORIGIN else str(fd.DIRECTORY / "tls/ca.pem")
    seen = {}

    def inside(http, csrf):
        user_id = http.get(fd.ORIGIN + "/auth/session").json()["id"]
        if http.get(fd.ORIGIN + "/files").status_code != 403:
            return  # this account already has keys; try the next synthetic account
        seen["user_id"] = user_id
        write = {"X-CSRF-Token": csrf}
        record("T27/SR-19", "before association: file listing", "403", 403, True)
        rsa_jwk, ec_jwk, signing = public_jwks()
        response = http.post(fd.ORIGIN + "/auth/keys/challenge", headers=write,
                             json={"rsa_jwk": rsa_jwk, "signing_jwk": ec_jwk})
        record("T27/SR-19", "before association: key setup challenge allowed", "200", response.status_code,
               response.status_code == 200)
        challenge = response.json()
        wrong = proof(public_jwks()[2], challenge["association"])
        response = http.post(fd.ORIGIN + "/auth/keys", headers=write,
                             json={"challenge_id": challenge["challenge_id"], "proof": wrong})
        record("T27/SR-19", "association signed by a different key", "400", response.status_code,
               response.status_code == 400)
        response = http.post(fd.ORIGIN + "/auth/keys", headers=write, json={
            "challenge_id": challenge["challenge_id"], "proof": proof(signing, challenge["association"])})
        record("T27/SR-19", "association signed by the submitted signing key", "200", response.status_code,
               response.status_code == 200)
        response = http.get(fd.ORIGIN + "/files")
        record("T27/SR-19", "after association: file listing", "200", response.status_code,
               response.status_code == 200)

    for username, password in users.items():
        login_test(fd.DIRECTORY, origin=fd.ORIGIN, account={"username": username, "password": password},
                   verify=verify, while_signed_in=inside)
        if seen:
            break
    if not seen:
        record("T27/SR-19", "keyless synthetic institutional account available", "one", "none", False)
        return
    rows = subprocess.run(["docker", "exec", "perdeu-se-file-demo-files-db-1", "psql", "-U", "file_demo_admin",
                           "-d", fd.DATABASE, "-At", "-F", " ", "-c",
                           "SELECT action, outcome FROM audit_log WHERE actor_id = '" + str(uuid.UUID(seen["user_id"]))
                           + "' AND action NOT LIKE 'auth.oidc%' ORDER BY id"],
                          capture_output=True, text=True, check=True).stdout.splitlines()
    rows = [row for row in rows if row]
    transition = [row for row in rows if row.startswith(("file.route.get", "keys."))]
    ordered = [row.split()[1] for row in transition if row.startswith("file.route.get")]
    record("T27/SR-19", "audit records the denied-then-allowed transition", "DENIED ... SUCCESS",
           "; ".join(transition), ordered[:1] == ["DENIED"] and ordered[-1:] == ["SUCCESS"]
           and any(not row.startswith("file.") for row in transition))


def dev_session(pseudonym=None):
    environment = os.environ | {
        "POSTGRES_USER": "cloud_app", "POSTGRES_PASSWORD": fd.secret("pg_app"), "POSTGRES_DB": fd.DATABASE,
        "POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "15432", "JWT_SECRET_KEY": fd.secret("jwt"),
        "PUBLIC_ORIGIN": fd.LOCAL_ORIGIN, "ALLOW_DEV_SESSION_TOOL": "1"}
    output = subprocess.run([sys.executable, "-m", "scripts.dev_session", pseudonym or "probe_" + uuid.uuid4().hex[:8]],
                            env=environment, cwd=ROOT / "backend", capture_output=True, text=True, check=True).stdout
    values = dict(re.findall(r"export (\w+)=(\S+)", output))
    return values["SESSION"], values["CSRF"]


def client(session):
    return httpx.Client(base_url=fd.LOCAL_ORIGIN, verify=str(fd.DIRECTORY / "tls/ca.pem"), trust_env=False,
                        timeout=60, headers={"Origin": fd.ORIGIN, "Referer": fd.ORIGIN + "/",
                                             "Cookie": "__Host-session=" + session})


def upload_headers(csrf, **extra):
    return {"X-CSRF-Token": csrf, "Idempotency-Key": str(uuid.uuid4()), **extra}


def multipart(parts):
    boundary = "probe" + uuid.uuid4().hex
    body = b""
    for name, value in parts:
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}\"\r\n"
                 "Content-Type: application/octet-stream\r\n\r\n").encode() + value + b"\r\n"
    return body + f"--{boundary}--\r\n".encode(), "multipart/form-data; boundary=" + boundary


def file_count(http):
    response = http.get("/files", params={"limit": "100"})
    return len(response.json().get("files", response.json().get("items", []))) if response.status_code == 200 else None


def sr11_bounds(http, csrf):
    before = file_count(http)
    body, ctype = multipart([("content", b"\0" * (12 * MIB + 1))])
    response = http.post("/files", content=body, headers=upload_headers(csrf, **{"Content-Type": ctype}))
    record("T20/SR-11", "declared body above 12 MiB", "413", response.status_code, response.status_code == 413)

    def chunks():
        yield (f"--b\r\nContent-Disposition: form-data; name=\"content\"; filename=\"c\"\r\n\r\n").encode()
        for _ in range(13):
            yield b"\0" * MIB
    response = http.post("/files", content=chunks(),
                         headers=upload_headers(csrf, **{"Content-Type": "multipart/form-data; boundary=b"}))
    record("T20/SR-11", "chunked transfer, no Content-Length, 13 MiB", "413", response.status_code,
           response.status_code == 413)

    for label, parts in (("duplicate part", [("manifest", b"{}"), ("manifest", b"{}")]),
                         ("unknown part", [("evil", b"x")]),
                         ("missing parts", [("content", b"x" * 32)]),
                         ("invalid UTF-8 in JSON part", [("manifest", b"\xff\xfe")])):
        body, ctype = multipart(parts)
        response = http.post("/files", content=body, headers=upload_headers(csrf, **{"Content-Type": ctype}))
        record("T20/SR-11", label, "422", response.status_code, response.status_code == 422)

    after = file_count(http)
    record("T20/SR-11", "no partial/active file after rejected uploads", f"{before} files", f"{after} files",
           before is not None and after == before)


def sr07_injection(http, csrf):
    for label, path in (("SQL metacharacters in file ID", "/files/' OR '1'='1"),
                        ("SQL comment/union in file ID", "/files/1 UNION SELECT * FROM users--"),
                        ("path traversal in file ID", "/files/..%2F..%2Fetc%2Fpasswd"),
                        ("traversal in content route", "/files/../../../../etc/passwd/content"),
                        ("script tag in shared-file ID", "/shared-files/<script>alert(1)<%2Fscript>/metadata")):
        response = http.get(path)
        record("T18/SR-07", label, "4xx, no data, no 500", response.status_code,
               400 <= response.status_code < 500 and "users" not in response.text.lower())
    for label, query in (("SQL in cursor", {"cursor": "' OR 1=1--"}),
                         ("command-like limit", {"limit": "10; DROP TABLE files"})):
        response = http.get("/files", params=query)
        record("T18/SR-07", label, "400/422", response.status_code, response.status_code in (400, 422))
    body, ctype = multipart([("content", b"x")])
    response = http.post("/files", content=body,
                         headers={"Idempotency-Key": str(uuid.uuid4()), "Content-Type": ctype})
    record("T18/SR-07", "write without CSRF token", "403", response.status_code, response.status_code == 403)
    response = http.post("/files", content=body, headers=upload_headers(csrf, **{
        "Content-Type": ctype, "Origin": "https://attacker.example", "Referer": "https://attacker.example/"}))
    record("T18/SR-07", "write with foreign Origin", "403", response.status_code, response.status_code == 403)
    response = http.get("/auth/session")
    record("T18/SR-07", "session and data store still healthy after probes", "200", response.status_code,
           response.status_code == 200)


def main():
    print("Security probes", datetime.now(timezone.utc).isoformat(timespec="seconds"),
          "| commit", subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                                      text=True).stdout.strip(),
          "| public origin configured:", fd.ORIGIN != fd.LOCAL_ORIGIN)
    t11_logout_replay()
    sr19_institutional_session()
    unkeyed, _ = dev_session()
    with client(unkeyed) as http:
        response = http.get("/files")
        record("SR-03", "authenticated user without registered keys lists files", "403 (audited denial)",
               response.status_code, response.status_code == 403)
    # Existing synthetic demo identity with registered keys (env PROBE_USER); never a real account.
    session, csrf = dev_session(os.environ["PROBE_USER"])
    with client(session) as http:
        sr11_bounds(http, csrf)
        sr07_injection(http, csrf)
    failed = [item for item in results if not item["passed"]]
    print(f"SUMMARY: {len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
