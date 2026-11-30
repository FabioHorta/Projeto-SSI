/*  =====================================================================
 * | file: files.js                                                     |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   AES-256-GCM encryption of file content and of the file  |
 * |            metadata (filename + MIME). Every encryption is bound   |
 * |            to its context (file ID, revision, purpose) through the |
 * |            Additional Authenticated Data (AAD), so ciphertext can  |
 * |            not be moved to another file/revision, and metadata can |
 * |            not be passed off as content (or the other way around). |
 * ======================================================================
*/

import { AES_GCM, AES_KEY_LENGTH_BITS, AES_TAG_LENGTH_BITS, AES_TAG_LENGTH_BYTES,
         NONCE_LENGTH_BYTES, FORMAT_VERSION, MAX_PLAINTEXT_BYTES, UUID_RE,
         MAX_METADATA_BYTES, MAX_FILENAME_BYTES, MAX_MIME_BYTES } from './params.js'
import { AuthenticationError, FormatError, LimitError, UnsupportedVersionError } from './errors.js'
import { canonicalBytes, utf8Encode, utf8Decode, toBase64Url, fromBase64Url } from './encoding.js'

// The two things we encrypt under the same DEK. They must never be interchangeable.
const PURPOSES = new Set(['content', 'metadata'])

/**
 * Generates a fresh file DEK (Data Encryption Key): AES-256-GCM.
 * extractable = true because the DEK has to be wrapped (RSA) and, later,
 * split (Shamir) -- both need the raw bytes. Never send it unwrapped.
 * @returns {Promise<CryptoKey>}
 */
export const generateDek = () => crypto.subtle.generateKey({name:AES_GCM, length:AES_KEY_LENGTH_BITS}, true, ['encrypt', 'decrypt'])

/** Generates a new file ID (UUID v4 string). */
export const generateFileId = () => crypto.randomUUID()
 
/* A fresh random 96-bit nonce for EVERY encryption. Reusing a nonce under the
 * same key breaks AES-GCM completely, so the nonce is never chosen by callers.
*/
const randomNonce = () => crypto.getRandomValues(new Uint8Array(NONCE_LENGTH_BYTES))

/**
 * Builds the AAD: canonical JSON of {format_version, file_id, revision, purpose}.
 * The exact same bytes must be rebuilt on decryption.
 * @param {string} fileId
 * @param {number} revision positive integer
 * @param {'content'|'metadata'} purpose
 * @returns {Uint8Array}
 * @throws {FormatError}
 */
export function buildAad(fileId, revision, purpose) {
    if (typeof fileId !== 'string' || !UUID_RE.test(fileId))
        throw new FormatError('invalid file ID')
    if (revision !== 1)
        throw new FormatError('invalid revision')
    if (!PURPOSES.has(purpose))
        throw new FormatError('invalid purpose')
 
    return canonicalBytes({ format_version: FORMAT_VERSION, file_id: fileId, revision, purpose })
}

// ---- internal AES-GCM helpers -------------------------------------------------
 
/* Encrypts and returns { nonce, ciphertext }, where ciphertext = encrypted bytes || 16-byte tag
 * (this is what Web Crypto returns, and the layout the contract asks for).
*/
async function seal(dek, plaintext, aad) {
    const nonce = randomNonce()
    const ct = await crypto.subtle.encrypt(
        { name: AES_GCM, iv: nonce, additionalData: aad, tagLength: AES_TAG_LENGTH_BITS },
        dek, plaintext)
    return { nonce, ciphertext: new Uint8Array(ct) }
}
 
/* Decrypts. Any failure (bad tag, wrong key, wrong AAD) is turned into the
 * same AuthenticationError so callers never see browser-specific messages
 * and never get unauthenticated plaintext.
*/
async function open(dek, nonce, ciphertext, aad) {
    if (!(nonce instanceof Uint8Array) || nonce.length !== NONCE_LENGTH_BYTES)
        throw new FormatError('invalid nonce length')
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length < AES_TAG_LENGTH_BYTES)
        throw new FormatError('ciphertext shorter than the tag')
 
    try {
        const pt = await crypto.subtle.decrypt(
            { name: AES_GCM, iv: nonce, additionalData: aad, tagLength: AES_TAG_LENGTH_BITS },
            dek, ciphertext)
        return new Uint8Array(pt)
    } catch {
        throw new AuthenticationError('decryption failed')
    }
}
 
// ---- file content -------------------------------------------------------------
 
/**
 * Encrypts the file content.
 * @param {CryptoKey} dek
 * @param {Uint8Array} plaintext original file bytes (at most 10 MiB)
 * @param {string} fileId
 * @param {number} revision
 * @returns {Promise<{nonce: Uint8Array, ciphertext: Uint8Array}>} ciphertext includes the tag
 * @throws {LimitError} if the file is too big
 */
export function encryptContent(dek, plaintext, fileId, revision) {
    if (!(plaintext instanceof Uint8Array)) throw new FormatError('plaintext must be a Uint8Array')
    if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new LimitError('file too large')
 
    return seal(dek, plaintext, buildAad(fileId, revision, 'content'))
}
 
/**
 * Decrypts the file content.
 * @returns {Promise<Uint8Array>}
 * @throws {AuthenticationError} tampering / wrong key / wrong file ID or revision
 */
export const decryptContent = (dek, nonce, ciphertext, fileId, revision) =>
    open(dek, nonce, ciphertext, buildAad(fileId, revision, 'content'))
 
// ---- file metadata ------------------------------------------------------------
 
/* Validates {filename, mime}. Used before encrypting AND after decrypting: the
 * server can not see this data, so the client must validate it before display.
 * MIME is only a claim made by the client, never a reliable type detection.
*/
function checkMetadata(m) {
    if (m === null || typeof m !== 'object') throw new FormatError('metadata must be an object')
    const { filename, mime } = m
 
    if (typeof filename !== 'string' || filename.length === 0 || Array.from(filename).some(c => c.codePointAt(0) < 32))
        throw new FormatError('invalid filename')
    if (utf8Encode(filename).length > MAX_FILENAME_BYTES)
        throw new LimitError('filename too long')
 
    // printable ASCII only
    if (typeof mime !== 'string' || !/^[\x20-\x7E]+$/.test(mime))
        throw new FormatError('invalid MIME')
    if (mime.length > MAX_MIME_BYTES)
        throw new LimitError('MIME too long')
 
    // only these two fields exist in schema v1 (extra fields are rejected on purpose)
    if (Object.keys(m).length !== 2) throw new FormatError('unknown metadata fields')
 
    return { filename, mime }
}

/**
 * Encrypts the metadata. Returns the transmitted envelope:
 * { format_version, nonce (base64url), ciphertext (base64url, tag appended) }.
 * @param {CryptoKey} dek
 * @param {{filename: string, mime: string}} metadata
 * @param {string} fileId
 * @param {number} revision
 * @returns {Promise<{format_version: number, nonce: string, ciphertext: string}>}
 */
export async function encryptMetadata(dek, metadata, fileId, revision) {
    const plain = canonicalBytes(checkMetadata(metadata))
    const { nonce, ciphertext } = await seal(dek, plain, buildAad(fileId, revision, 'metadata'))
 
    const envelope = {
        format_version: FORMAT_VERSION,
        nonce: toBase64Url(nonce),
        ciphertext: toBase64Url(ciphertext)
    }
 
    // The 16 KiB bound is on the whole transmitted envelope
    if (canonicalBytes(envelope).length > MAX_METADATA_BYTES)
        throw new LimitError('metadata envelope too large')
 
    return envelope
}

/**
 * Decrypts and validates the metadata envelope.
 * @returns {Promise<{filename: string, mime: string}>}
 * @throws {UnsupportedVersionError|AuthenticationError|FormatError}
 */
export async function decryptMetadata(dek, envelope, fileId, revision) {
    if (envelope === null || typeof envelope !== 'object') throw new FormatError('invalid envelope')
    if (envelope.format_version !== FORMAT_VERSION) throw new UnsupportedVersionError('unknown metadata version')
    if (Object.keys(envelope).sort().join() !== 'ciphertext,format_version,nonce')
        throw new FormatError('unknown metadata envelope fields')
    if (canonicalBytes(envelope).length > MAX_METADATA_BYTES) throw new LimitError('metadata envelope too large')
 
    const plain = await open(
        dek,
        fromBase64Url(envelope.nonce),
        fromBase64Url(envelope.ciphertext),
        buildAad(fileId, revision, 'metadata'))
 
    let obj
    try {
        obj = JSON.parse(utf8Decode(plain))
    } catch {
        throw new FormatError('metadata is not valid UTF-8 JSON')
    }
    return checkMetadata(obj)
}
