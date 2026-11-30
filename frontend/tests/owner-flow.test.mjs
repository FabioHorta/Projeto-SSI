import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js';
import { AuthenticationError, FormatError, LimitError } from '../crypto/src/errors.js';
import { createMemoryKeyStore } from '../crypto/src/key-store.js';
import {
    buildUploadRequest, discardUnregisteredVault, hasKeyVault, openOwnerOnlyDownload,
    lockKeyVault, prepareOwnerOnlyUpload, registerNewKeyPair, unlockKeyVault,
} from '../crypto/src/owner-flow.js';
import { MAX_PLAINTEXT_BYTES } from '../crypto/src/params.js';
import * as signatures from '../crypto/src/signatures.js';

const PASSWORD = 'correct horse battery staple';

/** Fake of the two backend endpoints; mirrors app/auth/key_registry.py's association layout. */
function fakeKeyApi(ownerId, { tamper = null } = {}) {
    const calls = { challenge: 0, proof: 0 };
    let pending = null;
    return {
        calls,
        async requestKeyChallenge({ rsa_jwk, signing_jwk }) {
            calls.challenge += 1;
            const challengeId = crypto.randomUUID();
            const ids = { rsa: crypto.randomUUID(), signing: crypto.randomUUID() };
            const payload = {
                domain: 'ssi-key-registration-v1',
                challenge_id: challengeId,
                owner_id: tamper === 'owner' ? crypto.randomUUID() : ownerId,
                session_id: 'a'.repeat(64),
                nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
                expires_at: new Date(Date.now() + (tamper === 'expired' ? -1000 : 300000))
                    .toISOString().replace('Z', '+00:00'),
                keys: [
                    { id: ids.rsa, purpose: 'rsa-oaep', public_jwk: tamper === 'rsa-jwk' ? { ...rsa_jwk, n: 'A'.repeat(512) } : rsa_jwk },
                    { id: ids.signing, purpose: 'ecdsa-signing', public_jwk: signing_jwk },
                ],
            };
            const bytes = new TextEncoder().encode(canonicalize(payload));
            pending = { challengeId, signing_jwk, bytes, ids };
            return {
                challenge_id: challengeId, association: toBase64Url(bytes),
                expires_at: payload.expires_at, rsa_key_id: ids.rsa, signing_key_id: ids.signing,
            };
        },
        async submitKeyProof({ challenge_id, proof }) {
            calls.proof += 1;
            assert.equal(challenge_id, pending.challengeId);
            assert.equal(proof.length, 86);
            const key = await crypto.subtle.importKey(
                'jwk', pending.signing_jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
            const ok = await crypto.subtle.verify(
                { name: 'ECDSA', hash: 'SHA-256' }, key, fromBase64Url(proof), pending.bytes);
            assert.equal(ok, true, 'proof must verify against the submitted signing key');
            return { rsa_key_id: pending.ids.rsa, signing_key_id: pending.ids.signing };
        },
    };
}

const ownerA = crypto.randomUUID();
const ownerB = crypto.randomUUID();
let store;
let vaultA;
let vaultB;
let apiA;

before(async () => {
    store = createMemoryKeyStore();
    apiA = fakeKeyApi(ownerA);
    await registerNewKeyPair({ userId: ownerA, password: PASSWORD, store, api: apiA });
    await registerNewKeyPair({ userId: ownerB, password: 'another password', store, api: fakeKeyApi(ownerB) });
    vaultA = await unlockKeyVault({ userId: ownerA, password: PASSWORD, store });
    vaultB = await unlockKeyVault({ userId: ownerB, password: 'another password', store });
});

const textBytes = (s) => new TextEncoder().encode(s);

async function roundTripInputs(bytes = textBytes('hello vault'), filename = 'relatório 😀.txt', mime = 'text/plain') {
    const prepared = await prepareOwnerOnlyUpload({ vault: vaultA, bytes, filename, mime });
    const bundle = {
        encrypted_metadata: structuredClone(prepared.parts.encrypted_metadata),
        manifest: structuredClone(prepared.parts.manifest),
        signature: prepared.parts.signature,
        wrapped_key: prepared.parts.wrapped_key,
    };
    return { prepared, bundle, content: new Uint8Array(prepared.parts.content) };
}

// ---- registration ----------------------------------------------------------

test('registration stores only encrypted keys and marks the vault registered', async () => {
    const record = await store.get(ownerA);
    assert.equal(record.phase, 'registered');
    assert.equal(apiA.calls.challenge, 1);
    assert.equal(apiA.calls.proof, 1);
    assert.equal(await hasKeyVault({ userId: ownerA, store }), true);
    const text = JSON.stringify(record);
    assert.ok(!text.includes(PASSWORD));
    assert.ok(!/"d":/.test(text), 'no private JWK parameter may be stored');
    assert.deepEqual(Object.keys(record.rsa_public_jwk).sort(), ['e', 'kty', 'n']);
});

test('registration refuses to overwrite an existing vault', async () => {
    await assert.rejects(
        registerNewKeyPair({ userId: ownerA, password: PASSWORD, store, api: fakeKeyApi(ownerA) }),
        FormatError);
});

for (const tamper of ['rsa-jwk', 'owner', 'expired']) {
    test(`registration signs nothing when the challenge is bad (${tamper})`, async () => {
        const localStore = createMemoryKeyStore();
        const user = crypto.randomUUID();
        const api = fakeKeyApi(user, { tamper });
        await assert.rejects(registerNewKeyPair({ userId: user, password: PASSWORD, store: localStore, api }), FormatError);
        assert.equal(api.calls.proof, 0);
        const record = await localStore.get(user);
        assert.equal(record.phase, 'staged');
        assert.equal(record.rsa_key_id, null);
        // the staged vault is never silently regenerated, but may be discarded: no IDs were ever staged
        assert.equal(await discardUnregisteredVault({ userId: user, store: localStore }), true);
        assert.equal(await localStore.get(user), null);
    });
}

test('a vault with staged key IDs cannot be discarded', async () => {
    await assert.rejects(discardUnregisteredVault({ userId: ownerA, store }), FormatError);
    assert.notEqual(await store.get(ownerA), null);
});

// ---- unlock ----------------------------------------------------------------

test('unlock fails with a wrong password and for a missing vault', async () => {
    await assert.rejects(unlockKeyVault({ userId: ownerA, password: 'wrong', store }), AuthenticationError);
    await assert.rejects(unlockKeyVault({ userId: crypto.randomUUID(), password: PASSWORD, store }), FormatError);
});

test('unlock detects a public key swapped inside the stored record', async () => {
    const record = await store.get(ownerA);
    const other = await store.get(ownerB);
    const localStore = createMemoryKeyStore();
    await localStore.create({ ...record, rsa_public_jwk: other.rsa_public_jwk });
    await assert.rejects(unlockKeyVault({ userId: ownerA, password: PASSWORD, store: localStore }), AuthenticationError);
});

test('lock() drops every key reference and blocks further use', async () => {
    const vault = await unlockKeyVault({ userId: ownerA, password: PASSWORD, store });
    vault.lock();
    assert.equal(vault.rsaPrivateKey, null);
    await assert.rejects(prepareOwnerOnlyUpload({ vault, bytes: textBytes('x'), filename: 'a', mime: 'a/b' }), FormatError);
});

test('lockKeyVault invalidates the vault and rejects non-vaults', async () => {
    const vault = await unlockKeyVault({ userId: ownerA, password: PASSWORD, store });
    lockKeyVault(vault);
    assert.equal(vault.rsaPrivateKey, null);
    assert.equal(vault.signingPrivateKey, null);
    assert.equal(vault.rsaPublicKey, null);
    assert.equal(vault.signingPublicKey, null);
    assert.equal(vault.registered, false);
    await assert.rejects(prepareOwnerOnlyUpload({ vault, bytes: textBytes('x'), filename: 'a', mime: 'a/b' }), FormatError);
    assert.doesNotThrow(() => lockKeyVault(vault));
    assert.throws(() => lockKeyVault(null), FormatError);
});

test('owner-flow.js makes no network calls and exports no fetch adapter', async () => {
    const mod = await import('../crypto/src/owner-flow.js');
    assert.equal('createKeyRegistrationApi' in mod, false);
    const { readFile } = await import('node:fs/promises');
    const src = await readFile(new URL('../crypto/src/owner-flow.js', import.meta.url), 'utf8');
    assert.equal(/\bfetch\b/.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '')), false);
});

// ---- upload / download --------------------------------------------------------

test('upload parts follow the owner-only contract', async () => {
    const { prepared } = await roundTripInputs();
    const { parts } = prepared;
    assert.equal(parts.signature.length, 86);
    assert.equal(fromBase64Url(parts.wrapped_key).length, 384);
    assert.equal(parts.manifest.owner_id, ownerA);
    assert.equal(parts.manifest.revision, 1);
    assert.equal(parts.manifest.sharing_mode, 'owner_only');
    assert.equal(parts.manifest.rsa_key_id, vaultA.rsaKeyId);
    assert.equal(parts.manifest.signing_key_id, vaultA.signingKeyId);
    assert.equal(await signatures.verifyManifest(vaultA.signingPublicKey, parts.manifest, parts.signature), true);
});

test('round trip returns the identical bytes, filename and MIME', async () => {
    const original = new Uint8Array(70000);
    for (let i = 0; i < original.length; i += 65536) crypto.getRandomValues(original.subarray(i, i + 65536));
    const { prepared, bundle, content } = await roundTripInputs(original, 'relatório 😀.bin', 'application/x-test');
    const result = await openOwnerOnlyDownload({ vault: vaultA, fileId: prepared.fileId, bundle, content });
    assert.deepEqual(result.bytes, original);
    assert.equal(result.filename, 'relatório 😀.bin');
    assert.equal(result.mime, 'application/x-test');
});

test('an empty MIME type becomes application/octet-stream; an empty file works', async () => {
    const { prepared, bundle, content } = await roundTripInputs(new Uint8Array(0), 'empty', '');
    const result = await openOwnerOnlyDownload({ vault: vaultA, fileId: prepared.fileId, bundle, content });
    assert.equal(result.mime, 'application/octet-stream');
    assert.equal(result.bytes.length, 0);
});

test('files over 10 MiB and invalid filenames are rejected before upload', async () => {
    await assert.rejects(
        prepareOwnerOnlyUpload({ vault: vaultA, bytes: new Uint8Array(MAX_PLAINTEXT_BYTES + 1), filename: 'big', mime: 'a/b' }),
        LimitError);
    await assert.rejects(
        prepareOwnerOnlyUpload({ vault: vaultA, bytes: textBytes('x'), filename: 'bad\nname', mime: 'a/b' }),
        FormatError);
});

test('every upload uses a fresh DEK, file ID, nonces and operation ID', async () => {
    const a = await roundTripInputs();
    const b = await roundTripInputs();
    assert.notEqual(a.prepared.fileId, b.prepared.fileId);
    assert.notEqual(a.prepared.operationId, b.prepared.operationId);
    assert.notEqual(a.prepared.parts.manifest.content_nonce, b.prepared.parts.manifest.content_nonce);
    assert.notEqual(a.prepared.parts.wrapped_key, b.prepared.parts.wrapped_key);
});

test('download rejects tampering anywhere in the bundle', async () => {
    const cases = {
        'flipped ciphertext byte': (x) => { x.content[0] ^= 1; },
        'truncated ciphertext': (x) => { x.content = x.content.slice(0, -1); },
        'altered metadata ciphertext': (x) => {
            const c = fromBase64Url(x.bundle.encrypted_metadata.ciphertext);
            c[0] ^= 1;
            x.bundle.encrypted_metadata.ciphertext = toBase64Url(c);
        },
        'altered wrapped key': (x) => {
            const w = fromBase64Url(x.bundle.wrapped_key);
            w[5] ^= 1;
            x.bundle.wrapped_key = toBase64Url(w);
        },
        'altered signature': (x) => {
            const s = fromBase64Url(x.bundle.signature);
            s[0] ^= 1;
            x.bundle.signature = toBase64Url(s);
        },
        'manifest changed after signing': (x) => { x.bundle.manifest.rsa_key_id = crypto.randomUUID(); },
    };
    for (const [label, tamper] of Object.entries(cases)) {
        const x = await roundTripInputs();
        tamper(x);
        await assert.rejects(
            openOwnerOnlyDownload({ vault: vaultA, fileId: x.prepared.fileId, bundle: x.bundle, content: x.content }),
            (error) => error instanceof AuthenticationError || error instanceof FormatError,
            label);
    }
});

test('download rejects another file ID, another owner and another vault', async () => {
    const x = await roundTripInputs();
    await assert.rejects(
        openOwnerOnlyDownload({ vault: vaultA, fileId: crypto.randomUUID(), bundle: x.bundle, content: x.content }),
        AuthenticationError);
    await assert.rejects(
        openOwnerOnlyDownload({ vault: vaultB, fileId: x.prepared.fileId, bundle: x.bundle, content: x.content }),
        AuthenticationError);
});

test('an unknown (older) signing key version is refused unless a trusted resolver supplies it', async () => {
    const x = await roundTripInputs();
    const lookalike = { ...vaultA, signingKeyId: crypto.randomUUID() };
    await assert.rejects(
        openOwnerOnlyDownload({ vault: lookalike, fileId: x.prepared.fileId, bundle: x.bundle, content: x.content }),
        FormatError);
    const result = await openOwnerOnlyDownload({
        vault: lookalike, fileId: x.prepared.fileId, bundle: x.bundle, content: x.content,
        resolveSigningKey: async (id) => (id === vaultA.signingKeyId ? vaultA.signingPublicKey : null),
    });
    assert.equal(result.filename, 'relatório 😀.txt');
});

// ---- request packaging -------------------------------------------------------

test('upload request has the five parts in order, the idempotency key and CSRF header', async () => {
    const { prepared } = await roundTripInputs();
    const first = buildUploadRequest(prepared, { csrfToken: 'csrf-token' });
    assert.deepEqual([...first.body.keys()],
        ['content', 'encrypted_metadata', 'manifest', 'signature', 'wrapped_key']);
    assert.equal(first.headers['Idempotency-Key'], prepared.operationId);
    assert.equal(first.headers['X-CSRF-Token'], 'csrf-token');
    assert.equal(first.body.get('content').name, 'content.bin');
    assert.equal(first.body.get('content').size, prepared.parts.content.length);
    assert.equal(first.body.get('signature'), prepared.parts.signature);

    // a retry re-packages the very same bytes
    const retry = buildUploadRequest(prepared, { csrfToken: 'csrf-token' });
    assert.deepEqual(new Uint8Array(await retry.body.get('content').arrayBuffer()), prepared.parts.content);
    assert.equal(await retry.body.get('manifest').text(), canonicalize(prepared.parts.manifest));
    assert.throws(() => buildUploadRequest(prepared, { csrfToken: '' }), FormatError);
});