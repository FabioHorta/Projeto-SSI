"""Disposable OpenBao (Raft) recovery E2E for AT-07, AT-11 and AT-26.

    python infra/e2e-kms-recovery.py

Creates one OpenBao container with Raft storage under a random prefix, loopback-only and
without TLS (synthetic data, removed at the end), with a 2-of-3 unseal quorum. Uses the
project's real workload ACLs from infra/kms-workloads.py. Never touches the project KMS.
Shares, tokens and snapshots stay in memory and are never printed.
"""

import base64
import importlib.util
import json
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "ssi-kmsrec-" + secrets.token_hex(4)
IMAGE = "quay.io/openbao/openbao@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9"
CONFIG = {"storage": {"raft": {"path": "/openbao/file", "node_id": "n1"}},
          # shortcut: plain HTTP on 127.0.0.1 for a disposable synthetic node; TLS is covered by e2e-owner-flow.py
          "listener": [{"tcp": {"address": "0.0.0.0:8200", "tls_disable": True}}],
          "api_addr": "http://127.0.0.1:8200", "cluster_addr": "http://127.0.0.1:8201",
          "disable_mlock": True, "ui": False}
checks, containers = [], []

spec = importlib.util.spec_from_file_location("kms_workloads_infra", ROOT / "infra" / "kms-workloads.py")
workloads = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workloads)


def ok(label, condition):
    checks.append((label, bool(condition)))
    print(("PASS " if condition else "FAIL ") + label, flush=True)
    if not condition:
        raise AssertionError(label)


def start(label):
    name = f"{PREFIX}-{label}"
    subprocess.run(["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::8200",
                    "-e", "BAO_LOCAL_CONFIG=" + json.dumps(CONFIG), IMAGE, "server"],
                   check=True, capture_output=True)
    containers.append(name)
    info = json.loads(subprocess.run(["docker", "inspect", name], check=True, capture_output=True).stdout)[0]
    port = int(info["NetworkSettings"]["Ports"]["8200/tcp"][0]["HostPort"])
    base = f"http://127.0.0.1:{port}/v1/"

    def api(method, path, payload=None, token=None, raw=None, expected=(200, 204)):
        data = raw if raw is not None else (json.dumps(payload).encode() if payload is not None else None)
        request = urllib.request.Request(base + path, data=data, method=method)
        if token:
            request.add_header("X-Vault-Token", token)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
        if status not in expected:
            raise RuntimeError(f"{method} {path} -> {status}")
        if raw is None and body[:1] == b"{":
            return status, json.loads(body)
        return status, body

    for _ in range(120):
        try:
            api("GET", "sys/seal-status")
            break
        except Exception:
            time.sleep(1)
    else:
        raise RuntimeError(f"{label} did not start")
    return name, api


def unseal(api, shares):
    status = None
    for share in shares:
        status = api("POST", "sys/unseal", {"key": share})[1]
    return status


def wait_sealed(api):
    for _ in range(60):  # the node seals itself shortly after a forced restore
        if api("GET", "sys/seal-status")[1]["sealed"]:
            return True
        time.sleep(1)
    return False


def destroy(name):
    subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True)
    containers.remove(name)


def main():
    plaintext = base64.b64encode(b"synthetic file DEK " + secrets.token_bytes(16)).decode()
    name_a, a = start("a")
    init = a("POST", "sys/init", {"secret_shares": 3, "secret_threshold": 2})[1]
    shares, root = init["keys_base64"], init["root_token"]

    # AT-26: the 2-of-3 quorum.
    ok("one unseal share alone leaves the KMS sealed", unseal(a, shares[:1])["sealed"])
    ok("a second distinct share unseals the KMS (2-of-3)", not unseal(a, shares[2:3])["sealed"])
    for _ in range(60):
        if a("GET", "sys/health", expected=(200, 429, 472, 473, 501, 503))[0] == 200:
            break
        time.sleep(1)

    a("POST", "sys/mounts/transit", {"type": "transit"}, token=root)
    a("POST", f"sys/auth/{workloads.MOUNT}", {"type": "approle"}, token=root)
    for role in ("runtime", "provisioner", "deleter"):
        a("PUT", f"sys/policies/acl/cloud-kms-{role}", {"policy": workloads.policy(role)}, token=root)
        a("POST", f"auth/{workloads.MOUNT}/role/{role}", workloads.role_config(role), token=root)
    role_path = f"auth/{workloads.MOUNT}/role/runtime"
    role_id = a("GET", role_path + "/role-id", token=root)[1]["data"]["role_id"]

    def login(secret_id):
        return a("POST", f"auth/{workloads.MOUNT}/login", {"role_id": role_id, "secret_id": secret_id},
                 expected=(200, 400, 403))

    # AT-11: SecretID rotation and runtime least privilege.
    old = a("POST", role_path + "/secret-id", {}, token=root)[1]["data"]
    ok("runtime logs in with the current SecretID", login(old["secret_id"])[0] == 200)
    new = a("POST", role_path + "/secret-id", {}, token=root)[1]["data"]
    ok("replacement SecretID logs in before the old one is retired", login(new["secret_id"])[0] == 200)
    a("POST", role_path + "/secret-id-accessor/destroy", {"secret_id_accessor": old["secret_id_accessor"]}, token=root)
    ok("a fresh login with the retired SecretID is refused", login(old["secret_id"])[0] != 200)
    runtime_login = login(new["secret_id"])[1]["auth"]
    ok("the rotated SecretID keeps exactly the runtime policy",
       runtime_login["token_policies"] == ["cloud-kms-runtime"])
    runtime = runtime_login["client_token"]

    a("POST", "transit/keys/file-at07", {}, token=root)
    ciphertext = a("POST", "transit/encrypt/file-at07", {"plaintext": plaintext}, token=runtime)[1]["data"]["ciphertext"]
    ok("stolen runtime token cannot delete a KE",
       a("DELETE", "transit/keys/file-at07", token=runtime, expected=(403,))[0] == 403)
    ok("stolen runtime token cannot export or read KE configuration",
       a("GET", "transit/keys/file-at07", token=runtime, expected=(403,))[0] == 403)
    ok("stolen runtime token cannot change ACL policies",
       a("PUT", "sys/policies/acl/escalate", {"policy": 'path "*" {capabilities=["sudo"]}'},
         token=runtime, expected=(403,))[0] == 403)
    ok("stolen runtime token cannot take a KMS snapshot",
       a("GET", "sys/storage/raft/snapshot", token=runtime, expected=(403,))[0] == 403)
    ok("stolen runtime token cannot mint SecretIDs",
       a("POST", role_path + "/secret-id", {}, token=runtime, expected=(403,))[0] == 403)

    # AT-07: snapshots before and after per-file KE destruction.
    before = a("GET", "sys/storage/raft/snapshot", token=root)[1]
    a("POST", "transit/keys/file-at07/config", {"deletion_allowed": True}, token=root)
    a("DELETE", "transit/keys/file-at07", token=root)
    ok("after deletion the live KMS cannot decrypt the envelope",
       a("POST", "transit/decrypt/file-at07", {"ciphertext": ciphertext}, token=runtime,
         expected=(200, 400, 403))[0] != 200)
    after = a("GET", "sys/storage/raft/snapshot", token=root)[1]

    # AT-26: total loss of the KMS host, rebuild from snapshot with a different pair of the original shares.
    destroy(name_a)
    name_b, b = start("b")
    fresh = b("POST", "sys/init", {"secret_shares": 3, "secret_threshold": 2})[1]
    unseal(b, fresh["keys_base64"][:2])
    time.sleep(3)
    b("POST", "sys/storage/raft/snapshot-force", token=fresh["root_token"], raw=after)
    ok("restored node is sealed with the original keyring", wait_sealed(b))
    refused = [b("POST", "sys/unseal", {"key": k}, expected=(200, 400))[0] for k in fresh["keys_base64"][:2]]
    ok("the rebuilt node's own shares cannot unseal the restored state",
       400 in refused and b("GET", "sys/seal-status")[1]["sealed"])
    b("POST", "sys/unseal", {"reset": True})
    ok("one original share is still not enough after host loss", unseal(b, shares[1:2])["sealed"])
    ok("another pair of original shares (2-of-3) unseals the restored KMS", not unseal(b, shares[2:3])["sealed"])
    time.sleep(3)
    ok("post-deletion snapshot restore does not bring the KE back",
       b("GET", "transit/keys/file-at07", token=root, expected=(200, 404))[0] == 404)
    ok("deletion recorded in a later snapshot survives total KMS rebuild",
       b("POST", "transit/decrypt/file-at07", {"ciphertext": ciphertext}, token=root,
         expected=(200, 400))[0] != 200)

    # AT-07 limit: a snapshot taken before the deletion resurrects the KE.
    b("POST", "sys/storage/raft/snapshot-force", token=root, raw=before)
    wait_sealed(b)
    unseal(b, [shares[0], shares[1]])
    time.sleep(3)
    status, body = b("POST", "transit/decrypt/file-at07", {"ciphertext": ciphertext}, token=root,
                     expected=(200, 400))
    resurrected = status == 200 and body["data"]["plaintext"] == plaintext
    ok("LIMIT DEMONSTRATED: restoring a pre-deletion snapshot recovers the deleted KE", resurrected)
    destroy(name_b)

    print(f"\nKMS RECOVERY E2E: {sum(p for _, p in checks)}/{len(checks)} checks passed", flush=True)


if __name__ == "__main__":
    try:
        main()
    finally:
        for leftover in list(containers):
            destroy(leftover)
