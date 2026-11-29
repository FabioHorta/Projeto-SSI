/*  =====================================================================
 * | file: crypto.test.js                                               | 
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   This file includes tests to ensure quality on the deli- |
 * |            vered crypto module.                                    |
 * |            Tested subjects: - encoding                             |
 * |                             - files                                |
 * |                             - key-vault                            |
 * |                             - signatures                           |
 * |                             - sharing                              |
 * |                                                                    |
 * ======================================================================
*/
import test from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
globalThis.crypto ??= webcrypto
import { canonicalize, toBase64Url, fromBase64Url, utf8Encode } from '../crypto/src/encoding.js'
import { FormatError, AuthenticationError, UnsupportedVersionError, LimitError } from '../crypto/src/errors.js'
import * as files from '../crypto/src/files.js'
import * as vault from '../crypto/src/key-vault.js'
import * as sig from '../crypto/src/signatures.js'
import * as sharing from '../crypto/src/sharing.js'

const ID = crypto.randomUUID()
const bytes = crypto.getRandomValues(new Uint8Array(1000))
const flip = (u8, i = 0) => { const c = u8.slice(); c[i] ^= 1; return c }
 

// encoding.js tests ----------------------------------------------------------------------------------
test('canonicalize: sorted keys, no whitespace, arrays keep order', () => {
    assert.equal(canonicalize({ b: 1, a: [2, { d: 1, c: 2 }] }), '{"a":[2,{"c":2,"d":1}],"b":1}')
})
 
test('canonicalize: rejects floats and undefined', () => {
    assert.throws(() => canonicalize({ a: 1.5 }), FormatError)
    assert.throws(() => canonicalize({ a: undefined }), FormatError)
})
 
test('base64url: known value and round trip', () => {
    const b = new Uint8Array([251, 255, 1])
    assert.equal(toBase64Url(b), '-_8B')
    assert.deepEqual(fromBase64Url('-_8B'), b)
})
 
test('base64url: rejects padding, bad characters, bad length, non-canonical tail', () => {
    for (const bad of ['AA==', 'A+/A', 'A', 'AB'])
        assert.throws(() => fromBase64Url(bad), FormatError, bad)
})

// files.js tests ----------------------------------------------------------------------------------------
test('content: round trip', async () => {
    const dek = await files.generateDek()
    const { nonce, ciphertext } = await files.encryptContent(dek, bytes, ID, 1)
    assert.equal(ciphertext.length, bytes.length + 16)  // tag appended
    assert.deepEqual(await files.decryptContent(dek, nonce, ciphertext, ID, 1), bytes)
})

test('content: tampered ciphertext / tag, wrong key, wrong id, wrong revision all fail', async () => {
    const dek = await files.generateDek()
    const { nonce, ciphertext } = await files.encryptContent(dek, bytes, ID, 1)
    
    await assert.rejects(files.decryptContent(dek, nonce, flip(ciphertext), ID, 1), AuthenticationError)
    await assert.rejects(files.decryptContent(dek, nonce, flip(ciphertext, ciphertext.length - 1), ID, 1), AuthenticationError)
    await assert.rejects(files.decryptContent(await files.generateDek(), nonce, ciphertext, ID, 1), AuthenticationError)
    await assert.rejects(files.decryptContent(dek, nonce, ciphertext, crypto.randomUUID(), 1), AuthenticationError)
    await assert.rejects(async () => files.decryptContent(dek, nonce, ciphertext, ID, 2), FormatError)
})

test('content: nonce is fresh every time', async () => {
    const dek = await files.generateDek()
    const a = await files.encryptContent(dek, bytes, ID, 1)
    const b = await files.encryptContent(dek, bytes, ID, 1)
    assert.notDeepEqual(a.nonce, b.nonce)
    assert.equal(a.nonce.length, 12)
})

test('content: limits and bad input', async () => {
    const dek = await files.generateDek()
    await assert.rejects(async () => files.encryptContent(dek, new Uint8Array(10_485_761), ID, 1), LimitError)
    await assert.rejects(async () => files.encryptContent(dek, bytes, 'not-a-uuid', 1), FormatError)
    await assert.rejects(async () => files.encryptContent(dek, bytes, ID, 0), FormatError)
})

test('metadata: round trip and unknown version', async () => {
    const dek = await files.generateDek()
    const meta = { filename: 'relatório.txt', mime: 'text/plain' }
    const env = await files.encryptMetadata(dek, meta, ID, 1)
    assert.deepEqual(await files.decryptMetadata(dek, env, ID, 1), meta)
    await assert.rejects(files.decryptMetadata(dek, { ...env, format_version: 2 }, ID, 1), UnsupportedVersionError)
})

test('metadata: size limits and extra fields', async () => {
    const dek = await files.generateDek()
    await assert.rejects(files.encryptMetadata(dek, { filename: 'a'.repeat(256), mime: 'x/y' }, ID, 1), LimitError)
    await assert.rejects(files.encryptMetadata(dek, { filename: 'a', mime: 'é' }, ID, 1), FormatError)
    await assert.rejects(files.encryptMetadata(dek, { filename: 'a', mime: 'x/y', extra: 1 }, ID, 1), FormatError)
})

test('purpose binding: metadata ciphertext cannot be opened as content', async () => {
    const dek = await files.generateDek()
    const env = await files.encryptMetadata(dek, { filename: 'a', mime: 'x/y' }, ID, 1)
    await assert.rejects(
        files.decryptContent(dek, fromBase64Url(env.nonce), fromBase64Url(env.ciphertext), ID, 1),
        AuthenticationError)
    })
    
// key-vault.js tests ----------------------------------------------------------------------------------------
test('rsa: wrap / unwrap gives a DEK that decrypts the content', async () => {
    const { publicKey, privateKey } = await vault.generateRsaKeyPair()
    const dek = await files.generateDek()
    const { nonce, ciphertext } = await files.encryptContent(dek, bytes, ID, 1)
    
    const wrapped = await vault.wrapDek(dek, publicKey)
    assert.equal(wrapped.length, 384)
    const dek2 = await vault.unwrapDek(wrapped, privateKey)
    assert.deepEqual(await files.decryptContent(dek2, nonce, ciphertext, ID, 1), bytes)
})

test('rsa: another private key or tampered wrap fails', async () => {
    const a = await vault.generateRsaKeyPair()
    const b = await vault.generateRsaKeyPair()
    const wrapped = await vault.wrapDek(await files.generateDek(), a.publicKey)
    await assert.rejects(vault.unwrapDek(wrapped, b.privateKey), AuthenticationError)
    await assert.rejects(vault.unwrapDek(flip(wrapped), a.privateKey), AuthenticationError)
    await assert.rejects(vault.unwrapDek(wrapped.slice(1), a.privateKey), FormatError)
})

test('private key blob: right password works, wrong password / tampering fail', async () => {
    const { publicKey, privateKey } = await vault.generateRsaKeyPair()
    const blob = await vault.exportPrivateKeyEncrypted(privateKey, 'correct horse', 'rsa')
    
    const restored = await vault.importPrivateKeyEncrypted(blob, 'correct horse')
    const dek = await files.generateDek()
    const dek2 = await vault.unwrapDek(await vault.wrapDek(dek, publicKey), restored)
    assert.ok(dek2)
    
    await assert.rejects(vault.importPrivateKeyEncrypted(blob, 'wrong'), AuthenticationError)
    const t = { ...blob, ciphertext: toBase64Url(flip(fromBase64Url(blob.ciphertext))) }
    await assert.rejects(vault.importPrivateKeyEncrypted(t, 'correct horse'), AuthenticationError)
    // changing key_type changes the AAD
    await assert.rejects(vault.importPrivateKeyEncrypted({ ...blob, key_type: 'ecdsa' }, 'correct horse'), AuthenticationError)
    await assert.rejects(vault.importPrivateKeyEncrypted({ ...blob, version: 9 }, 'correct horse'), UnsupportedVersionError)
})

test('public key export / import / fingerprint', async () => {
    const { publicKey } = await vault.generateRsaKeyPair()
    const spki = await vault.exportPublicKey(publicKey)
    const again = await vault.importPublicKey(spki, 'rsa')
    assert.equal(await vault.keyFingerprint(again), await vault.keyFingerprint(publicKey))
    assert.match(await vault.keyFingerprint(publicKey), /^[0-9a-f]{64}$/)
    await assert.rejects(vault.importPublicKey('AAAA', 'rsa'), FormatError)
})

// signatures.js tests ----------------------------------------------------------------------------------------
// Builds a complete valid manifest from real encryption output
async function sampleManifest() {
    const dek = await files.generateDek()
    const rsa = await vault.generateRsaKeyPair()
    const ecdsa = await sig.generateSigningKeyPair()
    const c = await files.encryptContent(dek, bytes, ID, 1)
    const metadataEnvelope = await files.encryptMetadata(dek, { filename: 'a', mime: 'x/y' }, ID, 1)
    const manifest = await sig.buildManifest({
        fileId: ID, revision: 1, ownerId: crypto.randomUUID(),
        contentNonce: c.nonce, contentCiphertext: c.ciphertext,
        metadataEnvelope, wrappedKey: await vault.wrapDek(dek, rsa.publicKey),
        rsaKeyId: crypto.randomUUID(),
        signingKeyId: crypto.randomUUID()
    })
    return { manifest, ecdsa }
}

test('manifest: sign / verify, signature is 86 chars (64 raw bytes)', async () => {
    const { manifest, ecdsa } = await sampleManifest()
    const s = await sig.signManifest(ecdsa.privateKey, manifest)
    assert.equal(s.length, 86)
    assert.equal(await sig.verifyManifest(ecdsa.publicKey, manifest, s), true)
})

test('manifest: key order does not matter (canonical bytes)', async () => {
    const { manifest, ecdsa } = await sampleManifest()
    const s = await sig.signManifest(ecdsa.privateKey, manifest)
    const reordered = Object.fromEntries(Object.entries(manifest).reverse())
    assert.equal(await sig.verifyManifest(ecdsa.publicKey, reordered, s), true)
})

test('manifest: altered field, altered signature, other key all rejected', async () => {
    const { manifest, ecdsa } = await sampleManifest()
    const s = await sig.signManifest(ecdsa.privateKey, manifest)
    const other = await sig.generateSigningKeyPair()
    
    await assert.rejects(sig.verifyManifest(ecdsa.publicKey, { ...manifest, owner_id: crypto.randomUUID() }, s), AuthenticationError)
    await assert.rejects(sig.verifyManifest(ecdsa.publicKey, manifest, toBase64Url(flip(fromBase64Url(s)))), AuthenticationError)
    await assert.rejects(sig.verifyManifest(other.publicKey, manifest, s), AuthenticationError)
    await assert.rejects(sig.verifyManifest(ecdsa.publicKey, manifest, 'AAAA'), FormatError)
})

test('manifest: unknown / missing fields and bad digests are rejected', async () => {
    const { manifest } = await sampleManifest()
    assert.throws(() => sig.checkManifest({ ...manifest, extra: 1 }), FormatError)
    const missing = { ...manifest }
    delete missing.owner_id
    assert.throws(() => sig.checkManifest(missing), FormatError)
    assert.throws(() => sig.checkManifest({ ...manifest, content_sha256: 'ABC' }), FormatError)
    assert.throws(() => sig.checkManifest({ ...manifest, sharing_mode: 'threshold' }), FormatError)
})

test('sha256Hex: known vector ("abc")', async () => {
    assert.equal(await sig.sha256Hex(utf8Encode('abc')),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
})

// sharing.js tests ----------------------------------------------------------------------------------------
test('shamir: any 4 of 5 recover, all 5 recover, 3 do not', () => {
    const secret = crypto.getRandomValues(new Uint8Array(32))
    const shares = sharing.splitSecret(secret, 4, 5)
    assert.deepEqual(sharing.combineShares(shares), secret)
    for (let skip = 0; skip < 5; skip++)
        assert.deepEqual(sharing.combineShares(shares.filter((_, i) => i !== skip)), secret)
    assert.throws(() => sharing.combineShares(shares.slice(0, 3)), FormatError)
})
 
test('shamir: reordered shares recover; duplicates and incompatible headers fail', () => {
    const secret = crypto.getRandomValues(new Uint8Array(32))
    const s = sharing.splitSecret(secret, 3, 5)
    assert.deepEqual(sharing.combineShares([s[4], s[1], s[3]]), secret)
    assert.throws(() => sharing.combineShares([s[0], s[0], s[1]]), FormatError)
    const other = sharing.splitSecret(secret, 3, 5)
    assert.notDeepEqual(sharing.combineShares([s[0], s[1], other[2]]), secret) // mixed sets give garbage...
    assert.throws(() => sharing.combineShares([s[0], s[1], sharing.splitSecret(secret, 2, 3)[0]]), FormatError) // ...unless k differs
})
 
test('shamir: one share alone shows nothing about the secret (sanity)', () => {
    // two different secrets can produce the same single share value: just check shares look random
    const a = sharing.splitSecret(new Uint8Array(32), 2, 3)[0].slice(3)
    assert.notDeepEqual(a, new Uint8Array(32))
})
 
test('shamir: parameter limits 2 <= k <= n <= 10', () => {
    const s = new Uint8Array(32)
    for (const [k, n] of [[1, 3], [4, 3], [2, 11], [2.5, 4]])
        assert.throws(() => sharing.splitSecret(s, k, n), FormatError, `${k}/${n}`)
    assert.equal(sharing.splitSecret(s, 10, 10).length, 10)
})
 
test('shamir: split a real DEK, rebuild it and decrypt; wrong share fails at decryption', async () => {
    const dek = await files.generateDek()
    const { nonce, ciphertext } = await files.encryptContent(dek, bytes, ID, 1)
    const shares = await sharing.splitDek(dek, 3, 5)
 
    const rebuilt = await sharing.combineDek([shares[0], shares[2], shares[4]])
    assert.deepEqual(await files.decryptContent(rebuilt, nonce, ciphertext, ID, 1), bytes)
 
    const bad = shares[2].slice(); bad[10] ^= 1  // a corrupted share
    const wrong = await sharing.combineDek([shares[0], bad, shares[4]])
    await assert.rejects(files.decryptContent(wrong, nonce, ciphertext, ID, 1), AuthenticationError)
})
 
test('shamir: share string round trip', () => {
    const s = sharing.splitSecret(new Uint8Array(32).fill(7), 2, 3)[1]
    assert.deepEqual(sharing.shareFromString(sharing.shareToString(s)), s)
})
