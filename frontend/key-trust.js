/** Independent first-contact verification. Fingerprints are SHA-256 of SPKI, computed locally. */
import { keyFingerprint } from './crypto/src/key-vault.js'

const PREFIX = 'ssi-verified-contact:'
const requireStorage = storage => {
    if (!storage) throw new Error('Contact verification storage is unavailable.')
    return storage
}
const same = (a, b) => a?.rsa === b.rsa && a?.signing === b.signing

export async function contactFingerprints(entry) {
    const rsa = await crypto.subtle.importKey('jwk', entry.rsa.public_jwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['wrapKey'])
    const signing = await crypto.subtle.importKey('jwk', entry.signing.public_jwk,
        { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
    if (rsa.algorithm.modulusLength !== 3072) throw new Error('Invalid RSA key size.')
    return { rsa: await keyFingerprint(rsa), signing: await keyFingerprint(signing) }
}

export async function vaultFingerprints(vault) {
    return { rsa: await keyFingerprint(vault.rsaPublicKey), signing: await keyFingerprint(vault.signingPublicKey) }
}

export async function confirmContactKeys(entry, expected, storage = globalThis.localStorage) {
    requireStorage(storage)
    if (!entry.id || !/^[a-f0-9]{64}$/.test(expected?.rsa || '') || !/^[a-f0-9]{64}$/.test(expected?.signing || ''))
        throw new Error('Enter both complete SHA-256 fingerprints obtained independently from the contact.')
    const actual = await contactFingerprints(entry)
    if (!same(expected, actual)) throw new Error('A contact fingerprint does not match. Do not share or approve.')
    storage.setItem(PREFIX + entry.id, JSON.stringify(actual))
    return actual
}

export async function verifyContactForUse(entry, vault, storage = globalThis.localStorage) {
    const actual = await contactFingerprints(entry)
    if (entry.id === vault.ownerId) {
        if (!same(await vaultFingerprints(vault), actual)) throw new Error('Own directory keys do not match the unlocked local vault.')
        return entry
    }
    const raw = requireStorage(storage).getItem(PREFIX + entry.id)
    if (raw === null) throw new Error(`Contact ${entry.name || entry.pseudonym || entry.id} is not independently verified. Use Contact key verification first.`)
    let expected
    try { expected = JSON.parse(raw) } catch { throw new Error('Stored contact verification is invalid.') }
    if (!same(expected, actual)) throw new Error('Verified contact keys changed. Stop and confirm the identity independently.')
    return entry
}
