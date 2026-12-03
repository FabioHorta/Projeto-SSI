import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalBytes, canonicalize, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js'
import { FormatError } from '../crypto/src/errors.js'
import { createOwnerDeletionAuthorization } from '../crypto/src/deletion.js'
import { DELETION_REQUEST_TTL_MS } from '../crypto/src/params.js'
import * as signatures from '../crypto/src/signatures.js'

const hex = (n) => 'ab'.repeat(n)
const ownerId = crypto.randomUUID()
const signingKeyId = crypto.randomUUID()
const manifest = () => ({
    format_version: 1,
    file_id: crypto.randomUUID(),
    revision: 1,
    sharing_mode: 'owner_only',
    owner_id: ownerId,
    encryption_algorithm: 'AES-256-GCM',
    content_nonce: toBase64Url(new Uint8Array(12).fill(1)),
    metadata_nonce: toBase64Url(new Uint8Array(12).fill(2)),
    content_sha256: hex(32),
    metadata_sha256: hex(32),
    wrapped_key_sha256: hex(32),
    rsa_key_id: crypto.randomUUID(),
    signing_key_id: signingKeyId,
})

const keys = await signatures.generateSigningKeyPair()
const base = (m, extra = {}) => ({ manifest: m, ownerId, signingKeyId, signingPrivateKey: keys.privateKey, ...extra })

/** The backend's OwnerDeletionRequest (extra=forbid) rules, restated. */
const SERVER_FIELDS = ['action', 'domain', 'expires_at', 'file_id', 'file_manifest_sha256', 'nonce', 'owner_id', 'request_id', 'revision', 'signing_key_id']
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

test('the signed request has exactly the backend OwnerDeletionRequest fields and formats', async () => {
    const m = manifest()
    const { signed_request: r } = await createOwnerDeletionAuthorization(base(m))
    assert.deepEqual(Object.keys(r).sort(), SERVER_FIELDS)
    assert.equal(r.domain, 'ssi-delete-request-v1')
    assert.equal(r.action, 'delete')
    assert.equal(r.revision, 1)
    assert.equal(r.file_id, m.file_id)
    assert.equal(r.owner_id, ownerId)
    assert.equal(r.signing_key_id, signingKeyId)
    assert.match(r.request_id, UUID)
    assert.match(r.file_manifest_sha256, /^[0-9a-f]{64}$/)
    assert.equal(r.nonce.length, 43)
    assert.equal(fromBase64Url(r.nonce).length, 32)
    assert.match(r.expires_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/)
})

test('file_manifest_sha256 is the SHA-256 of the canonical manifest bytes the server stores', async () => {
    const m = manifest()
    // The server stores rfc8785(manifest) with sorted keys and no whitespace; shuffle ours to prove order is irrelevant.
    const shuffled = Object.fromEntries(Object.entries(m).reverse())
    const { signed_request: r } = await createOwnerDeletionAuthorization(base(shuffled))
    const expectedText = canonicalize(m)
    assert.equal(expectedText.includes(' '), false)
    assert.ok(expectedText.startsWith('{"content_nonce":'))
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(expectedText)))
    assert.equal(r.file_manifest_sha256, [...digest].map((b) => b.toString(16).padStart(2, '0')).join(''))
})

test('expires_at is now + 4 minutes (whole seconds), never beyond the backend 5 minute limit', async () => {
    const now = Date.UTC(2026, 11, 2, 10, 0, 0, 789)
    const { signed_request: r } = await createOwnerDeletionAuthorization(base(manifest(), { now }))
    assert.equal(DELETION_REQUEST_TTL_MS, 4 * 60 * 1000)
    assert.equal(r.expires_at, '2026-12-02T10:04:00+00:00')
    const delta = Date.parse(r.expires_at) - now
    assert.ok(delta > 0 && delta <= 4 * 60 * 1000 && delta < 5 * 60 * 1000)
})

test('the signature verifies over the canonical bytes of the signed request and is 64 raw bytes', async () => {
    const { signed_request, signature } = await createOwnerDeletionAuthorization(base(manifest()))
    assert.equal(signature.length, 86)
    const sig = fromBase64Url(signature)
    assert.equal(sig.length, 64)
    assert.equal(await signatures.verify(keys.publicKey, canonicalBytes(signed_request), sig), true)
    const tampered = { ...signed_request, file_id: crypto.randomUUID() }
    assert.equal(await signatures.verify(keys.publicKey, canonicalBytes(tampered), sig), false)
})

test('each authorization has a fresh request_id and nonce', async () => {
    const m = manifest()
    const a = (await createOwnerDeletionAuthorization(base(m))).signed_request
    const b = (await createOwnerDeletionAuthorization(base(m))).signed_request
    assert.notEqual(a.request_id, b.request_id)
    assert.notEqual(a.nonce, b.nonce)
})

test('malformed input is refused before anything is signed', async () => {
    const m = manifest()
    await assert.rejects(createOwnerDeletionAuthorization(base({ ...m, owner_id: crypto.randomUUID() })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base({ ...m, extra: 1 })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base({ ...m, revision: 2 })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base({ ...m, sharing_mode: 'direct' })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base(m, { signingKeyId: null })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base(m, { signingKeyId: signingKeyId.toUpperCase() })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base(m, { signingPrivateKey: null })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization(base(m, { now: NaN })), FormatError)
    await assert.rejects(createOwnerDeletionAuthorization({ ...base(m), manifest: null }), FormatError)
})

test('canonical manifest JSON has no lone-key reordering sensitivity (digest is stable for equal manifests)', async () => {
    const m = manifest()
    const a = (await createOwnerDeletionAuthorization(base(m))).signed_request.file_manifest_sha256
    const b = (await createOwnerDeletionAuthorization(base({ ...m }))).signed_request.file_manifest_sha256
    assert.equal(a, b)
})
