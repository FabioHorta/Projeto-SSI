/*  =====================================================================
 * | file: signatures.js                                                |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   ECDSA P-256 signing/verification of the owner-only      |
 * |            manifest, SHA-256 digest helpers and the manifest       |
 * |            builder. The signature is EXTERNAL to the manifest and  |
 * |            covers its canonical JSON bytes (RFC 8785 subset).      |
 * |            Web Crypto already returns the raw 64-byte r||s, which  |
 * |            is the transport format; DER conversion (if the backend |
 * |            needs it) is the backend's explicit job.                |
 * ======================================================================
*/

import {
    ECDSA, ECDSA_CURVE, ECDSA_SIGNATURE_LENGTH_BYTES, SHA_256,
    FORMAT_VERSION, NONCE_LENGTH_BYTES, ENCRYPTION_ALGORITHM_ID, UUID_RE, HEX64_RE
} from './params.js'
import { AuthenticationError, FormatError } from './errors.js'
import { canonicalBytes, canonicalize, toBase64Url, fromBase64Url, toHex } from './encoding.js'
 
/**
 * Generates an ECDSA P-256 signing key pair.
 * The private key is extractable only so key-vault.js can export it
 * (encrypted) for local storage.
 * @returns {Promise<CryptoKeyPair>}
 */
export const generateSigningKeyPair = () =>
    crypto.subtle.generateKey({ name: ECDSA, namedCurve: ECDSA_CURVE }, true, ['sign', 'verify'])

// ---- SHA-256 ------------------------------------------------------------------
 
/** SHA-256 of the given bytes. @returns {Promise<Uint8Array>} 32 bytes */
export const sha256 = async (bytes) =>
    new Uint8Array(await crypto.subtle.digest(SHA_256, bytes))
 
/** SHA-256 as 64 lowercase hex characters (the format the contract requires). */
export const sha256Hex = async (bytes) => toHex(await sha256(bytes))
 
/* Digest coverage defined by the contract (do not change without the team):
 *  - content:      binary ciphertext || tag
 *  - metadata:     canonical JSON bytes of the transmitted metadata envelope
 *  - wrapped key:  decoded RSA ciphertext bytes (384 bytes)
*/
export const contentDigest = (ciphertext) => sha256Hex(ciphertext)
export const metadataDigest = (envelope) => sha256Hex(canonicalBytes(envelope))
export const wrappedKeyDigest = (wrappedKey) => sha256Hex(wrappedKey)

// ---- raw sign / verify ----------------------------------------------------------
 
/**
 * Signs bytes with ECDSA P-256 + SHA-256.
 * @param {CryptoKey} privateKey
 * @param {Uint8Array} bytes
 * @returns {Promise<Uint8Array>} raw r||s, 64 bytes
 */
export async function sign(privateKey, bytes) {
    const sig = new Uint8Array(
        await crypto.subtle.sign({ name: ECDSA, hash: SHA_256 }, privateKey, bytes))
 
    if (sig.length !== ECDSA_SIGNATURE_LENGTH_BYTES)
        throw new FormatError('unexpected signature length')
    return sig
}
 
/**
 * Verifies a raw r||s signature.
 * @returns {Promise<boolean>} false if the signature is simply wrong
 * @throws {FormatError} if the signature is not 64 bytes
 */
export async function verify(publicKey, bytes, signature) {
    if (!(signature instanceof Uint8Array) || signature.length !== ECDSA_SIGNATURE_LENGTH_BYTES)
        throw new FormatError('signature must be 64 bytes')
 
    return crypto.subtle.verify({ name: ECDSA, hash: SHA_256 }, publicKey, signature, bytes)
}
 
// ---- manifest -------------------------------------------------------------------
 
// Exactly these fields, nothing else (unknown fields are rejected)
const MANIFEST_FIELDS = [
    'format_version', 'file_id', 'revision', 'sharing_mode', 'owner_id',
    'encryption_algorithm', 'content_nonce', 'metadata_nonce',
    'content_sha256', 'metadata_sha256', 'wrapped_key_sha256',
    'rsa_key_id', 'signing_key_id'
]
 
// 12-byte nonce encoded as base64url (16 chars) - checked by decoding
function checkNonce(s, name) {
    if (fromBase64Url(s).length !== NONCE_LENGTH_BYTES) throw new FormatError(`invalid ${name}`)
    return s
}
 
function checkHex(s, name) {
    if (typeof s !== 'string' || !HEX64_RE.test(s)) throw new FormatError(`invalid ${name}`)
    return s
}
 
function checkId(s, name) {
    if (typeof s !== 'string' || s.length === 0 || s.length > 128) throw new FormatError(`invalid ${name}`)
    return s
}
 
// ? the following function may still be changed
/**
 * Validates a manifest (owner-only, v1) and returns a clean copy.
 * Used before signing and before verifying, so a malformed manifest is never signed.
 * ! For now im only assuming that the encryption_algorithm is "AES-256-GCM" (ENCRYPTION_ALGORITHM_ID in
 * ! params.js) because the document does not fix the string. 
 * TODO Agree it with Benedita -- which encryption algorithm shouldb e used?
 * @param {object} m
 * @returns {object}
 * @throws {FormatError}
 */
export function checkManifest(m) {
    if (m === null || typeof m !== 'object' || Array.isArray(m)) 
        throw new FormatError('manifest must be an object')
 
    const keys = Object.keys(m).sort()
    if (keys.join() !== [...MANIFEST_FIELDS].sort().join()) 
        throw new FormatError('manifest fields mismatch')
 
    if (m.format_version !== FORMAT_VERSION) 
        throw new FormatError('unsupported manifest version')
    if (typeof m.file_id !== 'string' || !UUID_RE.test(m.file_id)) 
        throw new FormatError('invalid file_id')
    if (!Number.isSafeInteger(m.revision) || m.revision < 1) 
        throw new FormatError('invalid revision')
    if (m.sharing_mode !== 'owner_only') 
        throw new FormatError('invalid sharing_mode')
    if (m.encryption_algorithm !== ENCRYPTION_ALGORITHM_ID) 
        throw new FormatError('invalid encryption_algorithm')
 
    checkId(m.owner_id, 'owner_id')
    checkNonce(m.content_nonce, 'content_nonce')
    checkNonce(m.metadata_nonce, 'metadata_nonce')
    checkHex(m.content_sha256, 'content_sha256')
    checkHex(m.metadata_sha256, 'metadata_sha256')
    checkHex(m.wrapped_key_sha256, 'wrapped_key_sha256')
    checkId(m.rsa_key_id, 'rsa_key_id')
    checkId(m.signing_key_id, 'signing_key_id')
 
    return { ...m }
}

/**
 * Builds the owner-only manifest from the pieces produced by files.js / key-vault.js.
 * @param {object} p
 * @param {string} p.fileId
 * @param {number} p.revision
 * @param {string} p.ownerId        taken from the authenticated session, NOT free input
 * @param {Uint8Array} p.contentNonce
 * @param {Uint8Array} p.contentCiphertext   ciphertext || tag
 * @param {{version:number, nonce:string, ciphertext:string}} p.metadataEnvelope
 * @param {Uint8Array} p.wrappedKey          RSA-OAEP output (384 bytes)
 * @param {string} p.rsaKeyId
 * @param {string} p.signingKeyId
 * @returns {Promise<object>}
 */
export async function buildManifest(p) {
    return checkManifest({
        format_version: FORMAT_VERSION,
        file_id: p.fileId,
        revision: p.revision,
        sharing_mode: 'owner_only',
        owner_id: p.ownerId,
        encryption_algorithm: ENCRYPTION_ALGORITHM_ID,
        content_nonce: toBase64Url(p.contentNonce),
        metadata_nonce: p.metadataEnvelope.nonce,
        content_sha256: await contentDigest(p.contentCiphertext),
        metadata_sha256: await metadataDigest(p.metadataEnvelope),
        wrapped_key_sha256: await wrappedKeyDigest(p.wrappedKey),
        rsa_key_id: p.rsaKeyId,
        signing_key_id: p.signingKeyId
    })
}

/**
 * Signs the manifest.
 * @returns {Promise<string>} unpadded base64url of the raw 64 bytes (86 chars)
 */
export async function signManifest(privateKey, manifest) {
    const sig = await sign(privateKey, canonicalBytes(checkManifest(manifest)))
    return toBase64Url(sig)
}
 
/**
 * Verifies a manifest signature.
 * The public key MUST come from the trusted registration history for
 * manifest.signing_key_id, never from the same message being verified.
 * @returns {Promise<true>}
 * @throws {AuthenticationError} if the signature does not match
 * @throws {FormatError} if the manifest or the signature encoding is malformed
 */
export async function verifyManifest(publicKey, manifest, signatureB64) {
    const sig = fromBase64Url(signatureB64)
    const ok = await verify(publicKey, canonicalBytes(checkManifest(manifest)), sig)
    if (!ok) throw new AuthenticationError('invalid manifest signature')
    return true
}

// Re-exported so tests/callers can see exactly what is being signed.
export const manifestCanonicalString = (manifest) => canonicalize(checkManifest(manifest))