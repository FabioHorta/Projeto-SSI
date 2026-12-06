"""T03: browser key vault on the real frontend code, across a browser restart (system Python + Playwright, Edge).

    python infra/t03-vault-browser.py

Serves frontend/ on 127.0.0.1, creates a vault with synthetic keys in IndexedDB, closes the browser, reopens the
same profile, inspects the stored record, unlocks with correct/wrong passwords, tampers with the record and measures
PBKDF2 (600,000 iterations) on this PC. CPU throttling does not slow native Web Crypto, so phones need a real run.
"""
import functools
import http.server
import json
from pathlib import Path
import platform
import tempfile
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
checks = []


def ok(label, condition):
    checks.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + label, flush=True)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


handler = functools.partial(Quiet, directory=str(ROOT / "frontend"))
handler.extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript",
                          ".mjs": "text/javascript"}
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
ORIGIN = f"http://127.0.0.1:{server.server_port}"  # loopback is a secure context: Web Crypto and IndexedDB work
USER = "4f1c2a3b-5d6e-4f70-8a91-b2c3d4e5f607"
PASSWORD = "synthetic-vault-password-T03"
IMPORTS = """
const kv = await import('/crypto/src/key-vault.js')
const sig = await import('/crypto/src/signatures.js')
const ks = await import('/crypto/src/key-store.js')
const flow = await import('/crypto/src/owner-flow.js')
const store = ks.createIndexedDbKeyStore()
"""

CREATE = IMPORTS + """
const rsa = await kv.generateRsaKeyPair()
const signing = await sig.generateSigningKeyPair()
await store.create({ version: ks.VAULT_RECORD_VERSION, user_id: USER, phase: 'staged',
  rsa_private_blob: await kv.exportPrivateKeyEncrypted(rsa.privateKey, PASSWORD, 'rsa'),
  signing_private_blob: await kv.exportPrivateKeyEncrypted(signing.privateKey, PASSWORD, 'ecdsa'),
  rsa_public_jwk: await kv.exportRegistrationJwk(rsa.publicKey),
  signing_public_jwk: await kv.exportRegistrationJwk(signing.publicKey),
  rsa_key_id: null, signing_key_id: null, challenge_id: null })
const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsa.privateKey))
return { pkcs8Prefix: btoa(String.fromCharCode(...pkcs8.slice(0, 24))) }
"""

INSPECT = IMPORTS + """
const raw = await store.get(USER)
const outcome = async (record, password) => {
  await store.remove(USER); await store.create(record)
  try { const v = await flow.unlockKeyVault({ userId: USER, password, store }); return { ok: true, vault: v } }
  catch (e) { return { ok: false, error: e.name } }
}
const flip = (b64) => { const c = b64[5] === 'A' ? 'B' : 'A'; return b64.slice(0, 5) + c + b64.slice(6) }
const results = { raw: JSON.stringify(raw) }
const good = await outcome(raw, PASSWORD)
results.correct = good.ok
results.nonExtractable = good.ok && !good.vault.rsaPrivateKey.extractable && !good.vault.signingPrivateKey.extractable
const probe = new TextEncoder().encode('t03 signing probe')
results.keysWork = good.ok && await sig.verify(good.vault.signingPublicKey, probe,
  await sig.sign(good.vault.signingPrivateKey, probe))
flow.lockKeyVault(good.vault)
results.lockedCleared = good.vault.rsaPrivateKey === null && good.vault.signingPrivateKey === null
results.wrong = (await outcome(raw, PASSWORD + 'x')).error
const blob = raw.rsa_private_blob
const cases = {
  salt: { ...raw, rsa_private_blob: { ...blob, salt: flip(blob.salt) } },
  nonce: { ...raw, rsa_private_blob: { ...blob, nonce: flip(blob.nonce) } },
  ciphertext: { ...raw, rsa_private_blob: { ...blob, ciphertext: flip(blob.ciphertext) } },
  key_type_swap: { ...raw, rsa_private_blob: raw.signing_private_blob, signing_private_blob: raw.rsa_private_blob },
  version: { ...raw, rsa_private_blob: { ...blob, version: 2 } },
  truncated: { ...raw, rsa_private_blob: { ...blob, ciphertext: blob.ciphertext.slice(0, 8) } },
  public_key_swap: { ...raw, rsa_public_jwk: (await kv.exportRegistrationJwk((await kv.generateRsaKeyPair()).publicKey)) },
}
results.tamper = {}
for (const [name, record] of Object.entries(cases)) {
  try { results.tamper[name] = (await outcome(record, PASSWORD)).ok ? 'UNLOCKED' : 'refused' }
  catch (e) { results.tamper[name] = 'refused (' + e.name + ')' }
}
await store.remove(USER); await store.create(raw)
results.restored = (await outcome(raw, PASSWORD)).ok
return results
"""

PBKDF2 = """
const salt = crypto.getRandomValues(new Uint8Array(16))
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(PASSWORD), 'PBKDF2', false, ['deriveBits'])
const times = []
for (let i = 0; i < 3; i++) {
  const t = performance.now()
  await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, 256)
  times.push(performance.now() - t)
}
times.sort((a, b) => a - b)
return times[1]
"""


def run(page, body):
    script = f"async () => {{ const USER = {json.dumps(USER)}; const PASSWORD = {json.dumps(PASSWORD)}; {body} }}"
    return page.evaluate(script)


profile = tempfile.mkdtemp(prefix="t03-profile-")
with sync_playwright() as p:
    browser = p.chromium.launch_persistent_context(profile, channel="msedge", headless=True)
    page = browser.new_page()
    page.goto(ORIGIN + "/index.html")
    created = run(page, CREATE)
    browser.close()
    ok("vault created in IndexedDB and the browser closed", bool(created))

    browser = p.chromium.launch_persistent_context(profile, channel="msedge", headless=True)
    page = browser.new_page()
    page.goto(ORIGIN + "/index.html")
    result = run(page, INSPECT)
    raw = json.loads(result["raw"])
    ok("after the restart the vault record is still in IndexedDB", raw.get("user_id") == USER)
    stored = json.dumps(raw)
    ok("stored record has no plaintext private key: no JWK 'd'/'p'/'q' members and no PKCS#8 prefix",
       all(f'"{m}"' not in stored for m in ("d", "p", "q", "dp", "dq", "qi"))
       and created["pkcs8Prefix"][:16] not in stored)
    ok("private keys are stored only as AES-GCM blobs with salt and nonce",
       all(set(raw[f]) == {"version", "key_type", "salt", "nonce", "ciphertext"}
           for f in ("rsa_private_blob", "signing_private_blob")))
    ok("correct password unlocks both keys and they work (sign/verify)", result["correct"] and result["keysWork"])
    ok("unlocked private keys are non-extractable", result["nonExtractable"])
    ok("lock() drops the private key references", result["lockedCleared"])
    ok(f"wrong password is refused ({result['wrong']})", result["wrong"] == "AuthenticationError")
    for name, outcome in result["tamper"].items():
        ok(f"tampered {name} is refused: {outcome}", outcome.startswith("refused"))
    ok("the original record still unlocks after the tamper cases", result["restored"])

    native = run(page, PBKDF2)
    browser.close()
server.shutdown()

print(f"\nPBKDF2-HMAC-SHA-256, 600,000 iterations (median of 3), Edge on {platform.system()} {platform.machine()}, "
      f"{platform.processor() or 'cpu'}:")
print(f"  native:              {native:7.0f} ms per derivation (unlock derives twice: RSA and signing blob)")
ok("PBKDF2 cost measured; a native unlock stays under 2 s", native * 2 < 2000)
print(f"\nT03 RESULT: {sum(checks)}/{len(checks)} checks passed")
