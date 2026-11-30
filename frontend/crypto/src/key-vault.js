/*  =====================================================================
 * | file: key-vault.js                                                 |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Key lifecycle in the browser: RSA-OAEP key pair (to     |
 * |            wrap file DEKs), wrapping/unwrapping of DEKs, public    |
 * |            key export/fingerprints, and password-protected export  |
 * |            of private keys (PBKDF2 -> AES-GCM) so they can be      |
 * |            stored at rest. Persisting the blob (IndexedDB) is done |
 * |            by the caller: it is not available outside a browser.   |
 * |            Use a DIFFERENT password for key unlock than for login. |
 * ======================================================================
*/

import {
    AES_GCM, AES_KEY_LENGTH_BITS, AES_TAG_LENGTH_BITS, AES_TAG_LENGTH_BYTES,
    NONCE_LENGTH_BYTES, FORMAT_VERSION,
    RSA_OAEP, RSA_OAEP_MODULUS_LENGTH_BITS, RSA_PUBLIC_EXPONENT, RSA_WRAPPED_KEY_BYTES,
    ECDSA, ECDSA_CURVE,
    PBKDF2, PBKDF2_ITERATIONS, SALT_LENGTH_BYTES, SHA_256
} from './params.js'
import { AuthenticationError, FormatError, UnsupportedVersionError } from './errors.js'
import { canonicalBytes, utf8Encode, toBase64Url, fromBase64Url, toHex } from './encoding.js'
 
const KEY_TYPES = new Set(['rsa', 'ecdsa'])

// ---- RSA-OAEP key pair (DEK wrapping) -----------------------------------------
 
/**
 * Generates the RSA-OAEP 3072 / SHA-256 key pair.
 * extractable = true only so the private key can be exported (encrypted) below.
 * @returns {Promise<CryptoKeyPair>}
 */
export const generateRsaKeyPair = () =>
    crypto.subtle.generateKey({
        name: RSA_OAEP,
        modulusLength: RSA_OAEP_MODULUS_LENGTH_BITS,
        publicExponent: RSA_PUBLIC_EXPONENT,
        hash: SHA_256
    }, true, ['wrapKey', 'unwrapKey', 'encrypt', 'decrypt'])

/**
 * Wraps (encrypts) the file DEK with the owner's RSA public key.
 * @param {CryptoKey} dek  must be extractable (files.js generateDek is)
 * @param {CryptoKey} rsaPublicKey
 * @returns {Promise<Uint8Array>} 384 bytes
 */
export async function wrapDek(dek, rsaPublicKey) {
    const wrapped = new Uint8Array(
        await crypto.subtle.wrapKey('raw', dek, rsaPublicKey, { name: RSA_OAEP }))
 
    if (wrapped.length !== RSA_WRAPPED_KEY_BYTES) throw new FormatError('unexpected wrapped key length')
    return wrapped
}

/**
 * Unwraps a DEK with the RSA private key.
 * @param {Uint8Array} wrapped 384 bytes
 * @param {CryptoKey} rsaPrivateKey
 * @param {boolean} [extractable=false] set true only if the DEK must be re-wrapped/split afterwards
 * @returns {Promise<CryptoKey>}
 * @throws {FormatError|AuthenticationError}
 */
export async function unwrapDek(wrapped, rsaPrivateKey, extractable = false) {
    if (!(wrapped instanceof Uint8Array) || wrapped.length !== RSA_WRAPPED_KEY_BYTES)
        throw new FormatError('wrapped key must be 384 bytes')
 
    try {
        return await crypto.subtle.unwrapKey(
            'raw', wrapped, rsaPrivateKey, { name: RSA_OAEP },
            { name: AES_GCM, length: AES_KEY_LENGTH_BITS }, extractable, ['encrypt', 'decrypt'])
    } catch {
        throw new AuthenticationError('could not unwrap key')
    }
}

// ---- public keys: export / import / fingerprint -------------------------------
 
/** Public SPKI for local export; backend registration uses exportRegistrationJwk instead. */
export async function exportPublicKey(publicKey) {
    return toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', publicKey)))
}

/** Export only the public JWK fields accepted by the backend's closed registration schema. */
export async function exportRegistrationJwk(publicKey) {
    if (publicKey?.type !== 'public') throw new FormatError('a public key is required')
    const algorithm = publicKey.algorithm
    const jwk = await crypto.subtle.exportKey('jwk', publicKey)
    if (algorithm.name === RSA_OAEP && algorithm.modulusLength === RSA_OAEP_MODULUS_LENGTH_BITS
        && algorithm.hash.name === SHA_256 && jwk.e === 'AQAB')
        return { kty: jwk.kty, n: jwk.n, e: jwk.e }
    if (algorithm.name === ECDSA && algorithm.namedCurve === ECDSA_CURVE)
        return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
    throw new FormatError('unsupported registration key')
}
 
// algorithm parameters needed to import a key of each type
const importParams = (keyType) => {
    if (keyType === 'rsa') return { name: RSA_OAEP, hash: SHA_256 }
    if (keyType === 'ecdsa') return { name: ECDSA, namedCurve: ECDSA_CURVE }
    throw new FormatError('unknown key type')
}

/**
 * Imports a public key received as base64url SPKI.
 * Remember: a submitted key proves nothing about identity. The caller has to
 * get it from the trusted registration history.
 * @param {string} spkiB64
 * @param {'rsa'|'ecdsa'} keyType
 * @returns {Promise<CryptoKey>}
 */
export async function importPublicKey(spkiB64, keyType) {
    const usages = keyType === 'rsa' ? ['wrapKey', 'encrypt'] : ['verify']
    try {
        return await crypto.subtle.importKey('spki', fromBase64Url(spkiB64), importParams(keyType), true, usages)
    } catch (e) {
        if (e instanceof FormatError) throw e
        throw new FormatError('invalid public key')
    }
}

/**
 * Local fingerprint: SHA-256 of SPKI as lowercase hex; not a server-assigned UUID key ID.
 * Use the UUIDs returned by backend registration as manifest key references.
 */
export async function keyFingerprint(publicKey) {
    const spki = await crypto.subtle.exportKey('spki', publicKey)
    return toHex(new Uint8Array(await crypto.subtle.digest(SHA_256, spki)))
}

// ---- password-protected private keys ------------------------------------------
 
/* Derives the AES key that protects the private key from the password.
 * No implicit Unicode normalisation is applied (same rule as the rest of the module):
 * the UI must always pass the password in the same form.
*/
async function deriveWrappingKey(password, salt) {
    if (typeof password !== 'string' || password.length === 0) throw new FormatError('password required')
 
    const base = await crypto.subtle.importKey('raw', utf8Encode(password), PBKDF2, false, ['deriveKey'])
    return crypto.subtle.deriveKey(
        { name: PBKDF2, salt, iterations: PBKDF2_ITERATIONS, hash: SHA_256 },
        base,
        { name: AES_GCM, length: AES_KEY_LENGTH_BITS },
        false,
        ['encrypt', 'decrypt'])
}

// AAD of the blob: ties it to its purpose and key type
const blobAad = (keyType) =>
    canonicalBytes({ format_version: FORMAT_VERSION, purpose: 'private-key', key_type: keyType })


/**
 * Exports a private key (PKCS#8) encrypted under the password.
 * @param {CryptoKey} privateKey must have been generated/imported as extractable
 * @param {string} password
 * @param {'rsa'|'ecdsa'} keyType
 * @returns {Promise<{version:number, key_type:string, salt:string, nonce:string, ciphertext:string}>}
 *          JSON-serialisable blob, safe to keep in IndexedDB
 */
export async function exportPrivateKeyEncrypted(privateKey, password, keyType) {
    if (!KEY_TYPES.has(keyType)) throw new FormatError('unknown key type')
 
    const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH_BYTES))
    const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH_BYTES))
    const wrappingKey = await deriveWrappingKey(password, salt)
    const pkcs8 = await crypto.subtle.exportKey('pkcs8', privateKey)
 
    const ct = await crypto.subtle.encrypt(
        { name: AES_GCM, iv: nonce, additionalData: blobAad(keyType), tagLength: AES_TAG_LENGTH_BITS },
        wrappingKey, pkcs8)
 
    return {
        version: FORMAT_VERSION,
        key_type: keyType,
        salt: toBase64Url(salt),
        nonce: toBase64Url(nonce),
        ciphertext: toBase64Url(new Uint8Array(ct))
    }
}

/**
 * Decrypts and imports a private key blob. The imported key is NOT extractable.
 * @param {object} blob result of exportPrivateKeyEncrypted
 * @param {string} password
 * @returns {Promise<CryptoKey>}
 * @throws {AuthenticationError} wrong password or modified blob
 * @throws {UnsupportedVersionError|FormatError}
 */
export async function importPrivateKeyEncrypted(blob, password) {
    if (blob === null || typeof blob !== 'object') throw new FormatError('invalid blob')
    if (blob.version !== FORMAT_VERSION) throw new UnsupportedVersionError('unknown key blob version')
    if (!KEY_TYPES.has(blob.key_type)) throw new FormatError('unknown key type')
 
    const salt = fromBase64Url(blob.salt)
    const nonce = fromBase64Url(blob.nonce)
    const ct = fromBase64Url(blob.ciphertext)
    if (salt.length !== SALT_LENGTH_BYTES || nonce.length !== NONCE_LENGTH_BYTES || ct.length < AES_TAG_LENGTH_BYTES)
        throw new FormatError('invalid blob lengths')
 
    const wrappingKey = await deriveWrappingKey(password, salt)
 
    let pkcs8
    try {
        pkcs8 = await crypto.subtle.decrypt(
            { name: AES_GCM, iv: nonce, additionalData: blobAad(blob.key_type), tagLength: AES_TAG_LENGTH_BITS },
            wrappingKey, ct)
    } catch {
        // wrong password and tampering are deliberately indistinguishable
        throw new AuthenticationError('wrong password or corrupted key')
    }
 
    const usages = blob.key_type === 'rsa' ? ['unwrapKey', 'decrypt'] : ['sign']
    return crypto.subtle.importKey('pkcs8', pkcs8, importParams(blob.key_type), false, usages)
}
