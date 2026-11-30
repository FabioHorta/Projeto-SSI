/*  =====================================================================
 * | file: owner-flow.js                                                |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Glue between the crypto primitives and the owner-only   |
 * |            browser flow (docs/architecture/OWNER-ONLY-CONTRACT.md  |
 * |            and docs/reviews/OWNER-FLOW-INTEGRATION-DESIGN.md):     |
 * |              - registerNewKeyPair   create + register keys         |
 * |              - unlockKeyVault       password -> usable keys        |
 * |              - prepareOwnerOnlyUpload   file -> the 5 upload parts |
 * |              - openOwnerOnlyDownload    verified bytes back        |
 * |                                                                    |
 * | Drafted, to review with others                                     |
 * |                                                                    |
 * | No new algorithm: everything here calls files.js, key-vault.js and |
 * | signatures.js. Network calls are NOT made here except through the  |
 * | small `api` adapter passed to registerNewKeyPair.                  |
 * ======================================================================
*/

import { canonicalize, fromBase64Url, toBase64Url, utf8Decode } from './encoding.js'
import { AuthenticationError, FormatError } from './errors.js'
import * as files from './files.js'
import * as keyVault from './key-vault.js'
import {
    ECDSA, ECDSA_CURVE, ECDSA_SIGNATURE_LENGTH_BYTES, RSA_OAEP, SHA_256, UUID_RE
} from './params.js'
import * as signatures from './signatures.js'
import { validateVaultRecord, VAULT_RECORD_VERSION } from './key-store.js'

export const KEY_REGISTRATION_DOMAIN = 'ssi-key-registration-v1'
const DEFAULT_MIME = 'application/octet-stream'
const MULTIPART_ORDER = ['content', 'encrypted_metadata', 'manifest', 'signature', 'wrapped_key']

const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v)
const sameJson = (a, b) => canonicalize(a) === canonicalize(b)

function requireUuid(value, name) {
    if (!isUuid(value)) throw new FormatError(`invalid ${name}`)
    return value
}

function requirePassword(password) {
    if (typeof password !== 'string' || password.length === 0) throw new FormatError('password required')
    return password
}

// ---- public key import (from the JWKs kept in the vault record) --------------

const importRsaPublic = (jwk) =>
    crypto.subtle.importKey('jwk', jwk, { name: RSA_OAEP, hash: SHA_256 }, true, ['wrapKey', 'encrypt'])
const importEcPublic = (jwk) =>
    crypto.subtle.importKey('jwk', jwk, { name: ECDSA, namedCurve: ECDSA_CURVE }, true, ['verify'])

// ---- 1. key creation and registration ---------------------------------------------

/*
 * Checks the server's challenge BEFORE signing anything. The association bytes
 * are what we sign, so we decode them and make sure they say exactly what we
 * asked for: our user, our two public keys (not substituted ones), the IDs the
 * server returned in the JSON, and a still-valid expiry.
 */
function checkChallenge(challenge, { userId, rsaJwk, signingJwk, now }) {
    if (!challenge || typeof challenge !== 'object') throw new FormatError('invalid challenge response')
    requireUuid(challenge.challenge_id, 'challenge_id')
    requireUuid(challenge.rsa_key_id, 'rsa_key_id')
    requireUuid(challenge.signing_key_id, 'signing_key_id')
    if (typeof challenge.association !== 'string') throw new FormatError('invalid association')

    const bytes = fromBase64Url(challenge.association)
    const text = utf8Decode(bytes)
    let payload
    try {
        payload = JSON.parse(text)
    } catch {
        throw new FormatError('association is not valid JSON')
    }
    if (canonicalize(payload) !== text) throw new FormatError('association is not canonical JSON')

    const fields = ['challenge_id', 'domain', 'expires_at', 'keys', 'nonce', 'owner_id', 'session_id']
    if (Object.keys(payload).sort().join() !== fields.join()) throw new FormatError('association fields mismatch')
    if (payload.domain !== KEY_REGISTRATION_DOMAIN) throw new FormatError('wrong association domain')
    if (payload.challenge_id !== challenge.challenge_id) throw new FormatError('association challenge mismatch')
    if (payload.owner_id !== userId) throw new FormatError('association owner mismatch')

    const expires = Date.parse(payload.expires_at)
    if (!Number.isFinite(expires) || expires <= now) throw new FormatError('challenge already expired')

    const keys = payload.keys
    if (!Array.isArray(keys) || keys.length !== 2) throw new FormatError('association keys mismatch')
    const [rsa, signing] = keys
    if (rsa?.purpose !== 'rsa-oaep' || signing?.purpose !== 'ecdsa-signing')
        throw new FormatError('association key purposes mismatch')
    if (rsa.id !== challenge.rsa_key_id || signing.id !== challenge.signing_key_id)
        throw new FormatError('association key IDs mismatch')
    if (rsa.id === signing.id) throw new FormatError('key IDs must differ')
    if (!sameJson(rsa.public_jwk, rsaJwk) || !sameJson(signing.public_jwk, signingJwk))
        throw new FormatError('association public keys differ from the submitted keys')

    return bytes
}

/**
 * Creates the RSA-OAEP and ECDSA key pairs, stores them (private keys
 * password-encrypted) in the key store, registers the public keys with the
 * server and marks the vault 'registered'.
 *
 * Order matters (OWNER-FLOW-INTEGRATION-DESIGN.md): the vault is persisted
 * BEFORE contacting the server, and the challenge/returned IDs are persisted
 * BEFORE the proof is sent, so a lost response never loses the private keys.
 * If something fails midway the 'staged' vault stays in the store; it is never
 * overwritten or regenerated silently.
 *
 * @param {object} p
 * @param {string} p.userId    authenticated account UUID (from the session)
 * @param {string} p.password  local vault password (not the SSO password)
 * @param {object} p.store     createIndexedDbKeyStore() / createMemoryKeyStore()
 * @param {object} p.api       { requestKeyChallenge(body), submitKeyProof(body) }
 * @param {() => number} [p.now] clock in ms (tests)
 * @returns {Promise<{userId:string, rsaKeyId:string, signingKeyId:string}>}
 */
export async function registerNewKeyPair({ userId, password, store, api, now = Date.now }) {
    requireUuid(userId, 'userId')
    requirePassword(password)
    if (await store.get(userId)) throw new FormatError('a key vault already exists for this user')

    const rsa = await keyVault.generateRsaKeyPair()
    const signing = await signatures.generateSigningKeyPair()
    const rsaJwk = await keyVault.exportRegistrationJwk(rsa.publicKey)
    const signingJwk = await keyVault.exportRegistrationJwk(signing.publicKey)

    let record = {
        version: VAULT_RECORD_VERSION,
        user_id: userId,
        phase: 'staged',
        rsa_private_blob: await keyVault.exportPrivateKeyEncrypted(rsa.privateKey, password, 'rsa'),
        signing_private_blob: await keyVault.exportPrivateKeyEncrypted(signing.privateKey, password, 'ecdsa'),
        rsa_public_jwk: rsaJwk,
        signing_public_jwk: signingJwk,
        rsa_key_id: null,
        signing_key_id: null,
        challenge_id: null
    }
    await store.create(record)

    const challenge = await api.requestKeyChallenge({ rsa_jwk: rsaJwk, signing_jwk: signingJwk })
    const association = checkChallenge(challenge, { userId, rsaJwk, signingJwk, now: now() })

    record = {
        ...record,
        rsa_key_id: challenge.rsa_key_id,
        signing_key_id: challenge.signing_key_id,
        challenge_id: challenge.challenge_id
    }
    await store.replace(record)

    const proof = toBase64Url(await signatures.sign(signing.privateKey, association))
    const result = await api.submitKeyProof({ challenge_id: challenge.challenge_id, proof })
    if (result?.rsa_key_id !== record.rsa_key_id || result?.signing_key_id !== record.signing_key_id)
        throw new FormatError('registration returned unexpected key IDs')

    await store.replace({ ...record, phase: 'registered' })
    return { userId, rsaKeyId: record.rsa_key_id, signingKeyId: record.signing_key_id }
}

/**
 * Removes a 'staged' vault ONLY if the server was never given key IDs for it
 * (nothing could have been registered). Otherwise the private keys might
 * belong to keys that already exist on the server, so the caller must
 * reconcile instead of discarding.
 * @returns {Promise<boolean>} true if a vault was removed
 */
export async function discardUnregisteredVault({ userId, store }) {
    requireUuid(userId, 'userId')
    const record = await store.get(userId)
    if (!record) return false
    validateVaultRecord(record)
    if (record.phase !== 'staged' || record.rsa_key_id !== null)
        throw new FormatError('this vault may already be registered; it cannot be discarded safely')
    await store.remove(userId)
    return true
}

/**
 * Minimal fetch-based adapter for the two key-registration endpoints. Cookie
 * session + X-CSRF-Token; the browser adds the Origin header itself.
 * Errors carry only the HTTP status (nothing from the response is echoed).
 */
export function createKeyRegistrationApi({ csrfToken, baseUrl = '', fetchImpl = globalThis.fetch }) {
    if (typeof csrfToken !== 'string' || csrfToken.length === 0) throw new FormatError('csrf token required')
    const post = async (path, body) => {
        const response = await fetchImpl(`${baseUrl}${path}`, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
            body: JSON.stringify(body)
        })
        if (!response.ok) throw new Error(`key registration request failed (HTTP ${response.status})`)
        return response.json()
    }
    return {
        requestKeyChallenge: (body) => post('/auth/keys/challenge', body),
        submitKeyProof: (body) => post('/auth/keys', body)
    }
}

// ---- 2. unlockKeyVault ------------------------------------------------------------

/** True if the user already has a local vault record. */
export async function hasKeyVault({ userId, store }) {
    return (await store.get(requireUuid(userId, 'userId'))) !== null
}

/*
 * Cheap proof that each private key really belongs to the public JWK stored
 * next to it. Without it, a tampered record could make us wrap new DEKs to a
 * public key the attacker chose.
 */
async function checkKeyPairs(rsaPrivate, rsaPublic, signingPrivate, signingPublic) {
    const probe = await files.generateDek()
    const wrapped = await keyVault.wrapDek(probe, rsaPublic)
    const unwrapped = await keyVault.unwrapDek(wrapped, rsaPrivate, true)
    const a = new Uint8Array(await crypto.subtle.exportKey('raw', probe))
    const b = new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped))
    if (a.length !== b.length || a.some((byte, i) => byte !== b[i]))
        throw new AuthenticationError('stored RSA keys do not match')

    const message = crypto.getRandomValues(new Uint8Array(32))
    const signature = await signatures.sign(signingPrivate, message)
    if (signature.length !== ECDSA_SIGNATURE_LENGTH_BYTES || !(await signatures.verify(signingPublic, message, signature)))
        throw new AuthenticationError('stored signing keys do not match')
}

/**
 * Unlocks the local vault with the password. The returned object keeps the
 * (non-extractable) private keys in memory only; call vault.lock() on logout
 * or account switch.
 *
 * @throws {AuthenticationError} wrong password, corrupted blob or mismatched keys
 * @throws {FormatError} no vault / malformed record
 * @returns {Promise<object>} vault: { ownerId, registered, rsaKeyId, signingKeyId,
 *          rsaPublicKey, rsaPrivateKey, signingPublicKey, signingPrivateKey, lock() }
 */
export async function unlockKeyVault({ userId, password, store }) {
    requireUuid(userId, 'userId')
    requirePassword(password)
    const record = await store.get(userId)
    if (!record) throw new FormatError('no key vault for this user')
    validateVaultRecord(record)
    if (record.user_id !== userId) throw new FormatError('vault belongs to another user')
    if (record.rsa_private_blob.key_type !== 'rsa' || record.signing_private_blob.key_type !== 'ecdsa')
        throw new FormatError('vault key types mismatch')

    const rsaPrivateKey = await keyVault.importPrivateKeyEncrypted(record.rsa_private_blob, password)
    const signingPrivateKey = await keyVault.importPrivateKeyEncrypted(record.signing_private_blob, password)
    let rsaPublicKey
    let signingPublicKey
    try {
        rsaPublicKey = await importRsaPublic(record.rsa_public_jwk)
        signingPublicKey = await importEcPublic(record.signing_public_jwk)
    } catch {
        throw new FormatError('invalid public key in vault')
    }
    await checkKeyPairs(rsaPrivateKey, rsaPublicKey, signingPrivateKey, signingPublicKey)

    const vault = {
        ownerId: userId,
        registered: record.phase === 'registered',
        rsaKeyId: record.rsa_key_id,
        signingKeyId: record.signing_key_id,
        rsaPublicKey,
        rsaPrivateKey,
        signingPublicKey,
        signingPrivateKey,
        lock() {
            vault.rsaPrivateKey = null
            vault.signingPrivateKey = null
            vault.rsaPublicKey = null
            vault.signingPublicKey = null
            vault.registered = false
        }
    }
    return vault
}

function requireUsableVault(vault) {
    if (!vault || !vault.registered || !vault.rsaPrivateKey || !vault.signingPrivateKey)
        throw new FormatError('vault is locked or not registered')
    requireUuid(vault.ownerId, 'ownerId')
    requireUuid(vault.rsaKeyId, 'rsaKeyId')
    requireUuid(vault.signingKeyId, 'signingKeyId')
}

// ---- 3. prepareOwnerOnlyUpload ------------------------------------------------------

/** Turns a browser File into the input prepareOwnerOnlyUpload expects. */
export async function fileToUploadInput(file) {
    return { bytes: new Uint8Array(await file.arrayBuffer()), filename: file.name, mime: file.type }
}

/**
 * Encrypts and signs one file for an owner-only upload (format v1).
 *
 * The result must be kept as-is for retries: same ciphertext, nonces,
 * signature and operationId (Idempotency-Key). Encrypting again would create a
 * different upload.
 *
 * @param {object} p
 * @param {object} p.vault     from unlockKeyVault (must be registered)
 * @param {Uint8Array} p.bytes original file bytes (max 10 MiB)
 * @param {string} p.filename
 * @param {string} [p.mime]    empty/missing becomes application/octet-stream
 * @returns {Promise<{fileId:string, operationId:string, parts:{content:Uint8Array,
 *          encrypted_metadata:object, manifest:object, signature:string, wrapped_key:string}}>}
 * @throws {LimitError|FormatError}
 */
export async function prepareOwnerOnlyUpload({ vault, bytes, filename, mime }) {
    requireUsableVault(vault)
    if (!(bytes instanceof Uint8Array)) throw new FormatError('file bytes must be a Uint8Array')

    const fileId = files.generateFileId()
    const revision = 1
    const dek = await files.generateDek()

    const content = await files.encryptContent(dek, bytes, fileId, revision)
    const metadata = await files.encryptMetadata(
        dek, { filename, mime: mime || DEFAULT_MIME }, fileId, revision)
    const wrappedKey = await keyVault.wrapDek(dek, vault.rsaPublicKey)

    const manifest = await signatures.buildManifest({
        fileId, revision, ownerId: vault.ownerId,
        contentNonce: content.nonce, contentCiphertext: content.ciphertext,
        metadataEnvelope: metadata, wrappedKey,
        rsaKeyId: vault.rsaKeyId, signingKeyId: vault.signingKeyId
    })
    const signature = await signatures.signManifest(vault.signingPrivateKey, manifest)

    return {
        fileId,
        operationId: crypto.randomUUID(),
        parts: {
            content: content.ciphertext,
            encrypted_metadata: metadata,
            manifest,
            signature,
            wrapped_key: toBase64Url(wrappedKey)
        }
    }
}

/**
 * Builds the POST /files request (headers + multipart body) from a prepared
 * upload. Safe to call again for each retry: it only re-packages the same bytes.
 * Do not set Content-Type yourself; the browser adds the multipart boundary.
 * @returns {{headers: object, body: FormData}}
 */
export function buildUploadRequest(prepared, { csrfToken }) {
    if (typeof csrfToken !== 'string' || csrfToken.length === 0) throw new FormatError('csrf token required')
    requireUuid(prepared?.operationId, 'operationId')
    const { parts } = prepared

    const body = new FormData()
    body.append('content', new Blob([parts.content], { type: 'application/octet-stream' }), 'content.bin')
    body.append('encrypted_metadata',
        new Blob([canonicalize(parts.encrypted_metadata)], { type: 'application/json' }), 'metadata.json')
    body.append('manifest',
        new Blob([canonicalize(parts.manifest)], { type: 'application/json' }), 'manifest.json')
    body.append('signature', parts.signature)
    body.append('wrapped_key', parts.wrapped_key)

    const order = [...body.keys()].join()
    if (order !== MULTIPART_ORDER.join()) throw new FormatError('multipart parts mismatch')

    return {
        headers: { 'Idempotency-Key': prepared.operationId, 'X-CSRF-Token': csrfToken },
        body
    }
}

// ---- 4. openOwnerOnlyDownload -------------------------------------------------------

/**
 * Verifies and decrypts a downloaded owner-only file.
 *
 * Checks, in this order, and throws on the first failure (no partial result):
 *   manifest schema, file ID / owner / key references, the three SHA-256
 *   digests, the ECDSA signature, RSA unwrap, then AES-GCM for metadata and content.
 *
 * @param {object} p
 * @param {object} p.vault        unlocked, registered vault
 * @param {string} p.fileId       the file the user asked for (NOT taken from the server reply)
 * @param {object} p.bundle       GET /files/{id}: { encrypted_metadata, manifest, signature, wrapped_key }
 * @param {Uint8Array} p.content  GET /files/{id}/content body
 * @param {(keyId:string) => Promise<CryptoKey>} [p.resolveSigningKey]
 *        trusted lookup for OLDER signing key versions; without it only the
 *        vault's current key IDs are accepted.
 * @returns {Promise<{fileId:string, filename:string, mime:string, bytes:Uint8Array}>}
 */
export async function openOwnerOnlyDownload({ vault, fileId, bundle, content, resolveSigningKey }) {
    requireUsableVault(vault)
    requireUuid(fileId, 'fileId')
    if (!bundle || typeof bundle !== 'object') throw new FormatError('invalid download bundle')
    if (!(content instanceof Uint8Array)) throw new FormatError('content must be a Uint8Array')

    const manifest = signatures.checkManifest(bundle.manifest)
    if (manifest.file_id !== fileId) throw new AuthenticationError('manifest is for a different file')
    if (manifest.owner_id !== vault.ownerId) throw new AuthenticationError('manifest belongs to another owner')
    if (manifest.rsa_key_id !== vault.rsaKeyId)
        throw new FormatError('file was encrypted for another RSA key version')

    const envelope = bundle.encrypted_metadata
    if (!envelope || typeof envelope !== 'object' || envelope.nonce !== manifest.metadata_nonce)
        throw new AuthenticationError('metadata nonce does not match the manifest')

    const wrappedKey = fromBase64Url(bundle.wrapped_key)
    if ((await signatures.contentDigest(content)) !== manifest.content_sha256)
        throw new AuthenticationError('content digest mismatch')
    if ((await signatures.metadataDigest(envelope)) !== manifest.metadata_sha256)
        throw new AuthenticationError('metadata digest mismatch')
    if ((await signatures.wrappedKeyDigest(wrappedKey)) !== manifest.wrapped_key_sha256)
        throw new AuthenticationError('wrapped key digest mismatch')

    let signingKey
    if (manifest.signing_key_id === vault.signingKeyId) signingKey = vault.signingPublicKey
    else if (resolveSigningKey) signingKey = await resolveSigningKey(manifest.signing_key_id)
    if (!signingKey) throw new FormatError('signing key version is not trusted')
    await signatures.verifyManifest(signingKey, manifest, bundle.signature)

    const dek = await keyVault.unwrapDek(wrappedKey, vault.rsaPrivateKey)
    const metadata = await files.decryptMetadata(dek, envelope, fileId, manifest.revision)
    const bytes = await files.decryptContent(
        dek, fromBase64Url(manifest.content_nonce), content, fileId, manifest.revision)

    return { fileId, filename: metadata.filename, mime: metadata.mime, bytes }
}
