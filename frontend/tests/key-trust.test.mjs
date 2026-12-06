import assert from 'node:assert/strict'
import test from 'node:test'
import { contactFingerprints, confirmContactKeys, verifyContactForUse } from '../key-trust.js'

const rsa = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 3072,
    publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['wrapKey', 'unwrapKey'])
const ec = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
const entry = { id: 'alice', rsa: { public_jwk: await crypto.subtle.exportKey('jwk', rsa.publicKey) },
    signing: { public_jwk: await crypto.subtle.exportKey('jwk', ec.publicKey) } }
const store = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, v) } }

test('AT-20 first contact is refused until both independently obtained fingerprints match', async () => {
    const storage = store(), owner = { ownerId: 'bob' }
    await assert.rejects(verifyContactForUse(entry, owner, storage), /not independently verified/)
    const expected = await contactFingerprints(entry)
    await assert.rejects(confirmContactKeys(entry, { ...expected, rsa: 'a'.repeat(64) }, storage), /does not match/)
    await assert.rejects(verifyContactForUse(entry, owner, storage), /not independently verified/)
    await confirmContactKeys(entry, expected, storage)
    await verifyContactForUse(entry, owner, storage)
    await assert.rejects(verifyContactForUse({ ...entry, id: 'mallory' }, owner, storage), /not independently verified/)
})

test('a contact signature key substitution fails even if the claimed fingerprints are unchanged', async () => {
    const storage = store(), expected = await contactFingerprints(entry)
    await confirmContactKeys(entry, expected, storage)
    const attacker = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const changed = { ...entry, signing: { public_jwk: await crypto.subtle.exportKey('jwk', attacker.publicKey), fingerprint: expected.signing } }
    await assert.rejects(verifyContactForUse(changed, { ownerId: 'bob' }, storage), /changed/)
})

test('own directory keys must match the unlocked local vault', async () => {
    const vault = { ownerId: 'alice', rsaPublicKey: rsa.publicKey, signingPublicKey: ec.publicKey }
    await verifyContactForUse(entry, vault, store())
    await assert.rejects(verifyContactForUse(entry, { ...vault, rsaPublicKey: null }, store()))
})
