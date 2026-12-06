"""Check Storage permissions using only the two disposable DEC-06 Auth identities."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))

from app.audit_checkpoints import SupabaseCheckpointStore, checkpoint_name  # noqa: E402
from app.audit_verify import ChainReport, create_checkpoint, verify_checkpoint  # noqa: E402


BUCKET = "audit-checkpoints"
CHAIN = "permissions-test"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def scope(token, origin, role):
    """Check fixture selection locally. Supabase still validates each session."""
    _, payload, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    metadata = claims["app_metadata"]
    if (claims["role"] != "authenticated" or claims["iss"] != f"{origin}/auth/v1"
            or metadata["audit_role"] != role or metadata["audit_chain_id"] != CHAIN):
        raise ValueError("Use the authorized test identity for this project and chain.")
    return claims["sub"]


def request(opener, method, url, key=None, token=None, body=None, upsert="false"):
    headers = {"Content-Type": "application/json", "x-upsert": upsert, "Cache-Control": "no-store"}
    if key:
        headers["apikey"] = key
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = opener.open(Request(url, data=body, method=method, headers=headers), timeout=15)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read(65537)


def denial(response, *, conflict=False):
    status, body = response
    denied = {401, 403, 404}
    if conflict:
        denied.add(409)
    if status in denied:
        return True
    if status != 400:
        return False
    try:
        return int(json.loads(body).get("statusCode", 0)) in denied
    except (ValueError, TypeError, AttributeError):
        return False


def main():
    origin = os.environ["SUPABASE_URL"].rstrip("/")
    key = os.environ["SUPABASE_PUBLISHABLE_KEY"]
    uploader = os.environ["SUPABASE_UPLOADER_ACCESS_TOKEN"]
    confirm = os.environ["SUPABASE_CONFIRM_ACCESS_TOKEN"]
    verifier = os.environ["SUPABASE_VERIFIER_ACCESS_TOKEN"]
    if not re.fullmatch(r"https://[a-z0-9]+\.supabase\.co", origin):
        raise ValueError("Use the managed Supabase HTTPS origin.")
    if not re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]+", key):
        raise ValueError("Use the publishable key and separate scoped sessions.")
    identities = {
        scope(uploader, origin, "checkpoint_uploader"),
        scope(confirm, origin, "checkpoint_verifier"),
        scope(verifier, origin, "checkpoint_verifier"),
    }
    if len(identities) != 3:
        raise ValueError("Use separate uploader, publisher-confirmation and independent verifier identities.")

    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    signing_key = ec.generate_private_key(ec.SECP256R1())
    sequence = uuid4().int % (10**12 - 2)
    row = SimpleNamespace(id=1, record_hash="1" * 64)
    document = create_checkpoint(ChainReport(True, 1, row.id, row.record_hash), chain_id=CHAIN,
                                 sequence=sequence, private_key=signing_key)
    store = SupabaseCheckpointStore(project_url=origin, bucket=BUCKET, key_provider=lambda: uploader,
                                    publishable_key=key, opener=opener)
    confirm_store = SupabaseCheckpointStore(project_url=origin, bucket=BUCKET,
                                             key_provider=lambda: confirm, publishable_key=key,
                                             opener=opener)
    name = store.put(CHAIN, sequence, document)
    print("PASS SR-08 uploader insert via repository adapter")
    if confirm_store.read(name) != document or name not in confirm_store.list_sequence(CHAIN, sequence):
        print("FAIL SR-10 publisher confirmation adapter read/list")
        return 1
    print("PASS SR-10 publisher confirmation adapter verifies exact bytes and sequence inventory")
    objects = f"{origin}/storage/v1/object"
    target = f"{objects}/{BUCKET}/{name}"
    fresh = f"{objects}/{BUCKET}/{checkpoint_name(CHAIN, sequence + 1, document)}"
    read_url = f"{objects}/authenticated/{BUCKET}/{name}"
    list_url = f"{objects}/list/{BUCKET}"
    listing = json.dumps({"prefix": CHAIN, "search": name.split("/", 1)[1], "limit": 10}).encode()
    removal = json.dumps({"prefixes": [name]}).encode()
    checks = []

    def result(label, response, passed):
        checks.append(passed)
        print(f"{'PASS' if passed else 'FAIL'} {label}: HTTP {response[0]}")

    def reject(label, method, url, token=None, body=None, *, upsert="false", conflict=False, api=key):
        response = request(opener, method, url, api, token, body, upsert)
        result(label, response, denial(response, conflict=conflict))

    def reject_removal(label, token):
        response = request(opener, "DELETE", f"{objects}/{BUCKET}", key, token, removal)
        # Storage can return an empty array when RLS filters every requested object.
        result(label, response, denial(response) or (response[0] == 200 and json.loads(response[1]) == []))

    before = request(opener, "GET", read_url, key, verifier)
    result("SR-10 verifier download", before, before == (200, document))
    visible = request(opener, "POST", list_url, key, verifier, listing)
    result("SR-08 verifier lists fixture", visible,
           visible[0] == 200 and any(entry.get("name") == name.split("/", 1)[1] for entry in json.loads(visible[1])))
    if not all(checks):
        return 1
    changed = b'{"fixture":"replacement"}'
    reject("SR-08 uploader update denied", "PUT", target, uploader, changed)
    reject_removal("SR-08 uploader cannot delete fixture", uploader)
    reject("SR-08 uploader upsert of existing object denied", "POST", target, uploader, changed,
           upsert="true", conflict=True)
    reject("SR-08 uploader upsert of new object denied", "POST", fresh, uploader, document, upsert="true")
    reject("SR-08 uploader read denied", "GET", read_url, uploader)
    hidden = request(opener, "POST", list_url, key, uploader, listing)
    result("SR-08 uploader list exposes no objects", hidden,
           denial(hidden) or (hidden[0] == 200 and json.loads(hidden[1]) == []))
    reject("SR-08 verifier insert denied", "POST", fresh, verifier, document)
    reject_removal("SR-08 verifier cannot delete fixture", verifier)
    reject("SR-08 anonymous download denied", "GET", read_url)
    reject("SR-08 unauthenticated public URL denied", "GET", f"{objects}/public/{BUCKET}/{name}", api=None)
    after = request(opener, "GET", read_url, key, verifier)
    result("SR-10 original bytes and signature preserved", after,
           before == after and verify_checkpoint(after[1], signing_key.public_key(), [row]) is None)
    print(f"Synthetic object SHA-256: {hashlib.sha256(document).hexdigest()}")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, ValueError, OSError, URLError, RuntimeError) as error:
        sys.exit(f"FAIL: test could not complete ({type(error).__name__})")
