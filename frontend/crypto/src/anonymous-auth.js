/** Browser helpers for the backend's signed anonymous login protocol. */
import { ECDSA_SIGNATURE_LENGTH_BYTES, UUID_RE } from './params.js'
import * as keyVault from './key-vault.js'
import * as signatures from './signatures.js'
import { canonicalize, fromBase64Url, toBase64Url, utf8Decode } from './encoding.js'
import { FormatError } from './errors.js'
import { validateVaultRecord, VAULT_RECORD_VERSION } from './key-store.js'

export const ANONYMOUS_LOGIN_DOMAIN = 'ssi-anonymous-login-v1'
// The backend issues challenges valid for 2 min. Anything claiming much more is not our server's
// challenge, and a long-lived signed blob is worth more to an attacker.
const MAX_CHALLENGE_LIFETIME_MS = 5 * 60 * 1000
const NONCE_RE = /^[A-Za-z0-9_-]{32,}$/
const PSEUDONYM_RE = /^anon-[A-Za-z0-9_-]{1,59}$/

const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v)
const sameJson = (a, b) => canonicalize(a) === canonicalize(b)

function requireApi(api) {
    if (!api?.requestAnonymousChallenge || !api?.completeAnonymousLogin)
        throw new FormatError('anonymous authentication API is required')
}

/*
 * Parses the challenge BEFORE signing. The signature is made over the server's bytes, so without
 * this check the server (or anyone in the middle) could use the login key as a signing oracle for
 * a manifest or a deletion request. We decode the bytes and require that they are exactly an
 * anonymous-login challenge of the expected mode, for OUR keys, that has not expired.
 * Returns the exact bytes that were checked (and that must be signed).
 */
function checkChallenge(challenge, expected, now) {
    if (!challenge || typeof challenge !== 'object') throw new FormatError('invalid authentication challenge')
    if (!isUuid(challenge.challenge_id)) throw new FormatError('invalid challenge_id')
    if (typeof challenge.challenge !== 'string') throw new FormatError('invalid authentication challenge')

    const bytes = fromBase64Url(challenge.challenge)
    let text
    let payload
    try {
        text = utf8Decode(bytes)
        payload = JSON.parse(text)
    } catch {
        throw new FormatError('challenge is not valid JSON')
    }
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload))
        throw new FormatError('challenge must be an object')
    if (canonicalize(payload) !== text) throw new FormatError('challenge is not canonical JSON')

    const fields = expected.mode === 'enrol'
        ? ['challenge_id', 'domain', 'expires_at', 'mode', 'nonce', 'rsa_jwk', 'signing_jwk']
        : ['challenge_id', 'domain', 'expires_at', 'mode', 'nonce', 'signing_jwk', 'user_id']
    if (Object.keys(payload).sort().join() !== fields.join()) throw new FormatError('challenge fields mismatch')
    if (payload.domain !== ANONYMOUS_LOGIN_DOMAIN) throw new FormatError('wrong challenge domain')
    if (payload.mode !== expected.mode) throw new FormatError('wrong challenge mode')
    if (payload.challenge_id !== challenge.challenge_id) throw new FormatError('challenge id mismatch')
    if (typeof payload.nonce !== 'string' || !NONCE_RE.test(payload.nonce)) throw new FormatError('invalid challenge nonce')

    const expires = typeof payload.expires_at === 'string' ? Date.parse(payload.expires_at) : NaN
    if (!Number.isFinite(expires) || expires <= now) throw new FormatError('challenge already expired')
    if (expires > now + MAX_CHALLENGE_LIFETIME_MS) throw new FormatError('challenge expiry is too far ahead')

    if (!sameJson(payload.signing_jwk, expected.signingJwk))
        throw new FormatError('challenge signing key is not ours')
    if (expected.mode === 'enrol') {
        if (!sameJson(payload.rsa_jwk, expected.rsaJwk)) throw new FormatError('challenge RSA key is not ours')
    } else if (payload.user_id !== expected.userId) {
        throw new FormatError('challenge is for another account')
    }
    return bytes
}

async function signChallengeBytes(signingPrivateKey, bytes) {
    const signature = await signatures.sign(signingPrivateKey, bytes)
    if (signature.length !== ECDSA_SIGNATURE_LENGTH_BYTES)
        throw new FormatError('invalid authentication signature length')
    return toBase64Url(signature)
}

/**
 * Creates an anonymous account with an invitation. The private keys never leave this function:
 * they are encrypted with `password` and persisted in the key vault (`store`) before the server
 * is contacted, as registerNewKeyPair does.
 *
 * The vault is keyed by user ID, which the server only assigns at the end, so it is first staged
 * under a temporary local ID and moved to the real one ('registered', with the server's key IDs
 * and the generated pseudonym) once the login succeeds. If anything fails BEFORE the final login
 * request is sent, the staged vault is removed (nothing can exist on the server). If it fails
 * after, the staged vault is kept so the keys are never lost.
 *
 * @param {object} p
 * @param {string} p.invitation One-time invitation from the backend.
 * @param {string} p.password   Local vault password (not a login secret).
 * @param {object} p.store      createIndexedDbKeyStore() / createMemoryKeyStore()
 * @param {object} p.api        Functions requestAnonymousChallenge(body) and completeAnonymousLogin(body).
 * @param {() => number} [p.now] clock in ms (tests)
 * @returns {Promise<{account:object, userId:string, pseudonym:string, rsaKeyId:string, signingKeyId:string}>}
 */
export async function enrollAnonymous({ invitation, password, store, api, now = Date.now }) {
    if (typeof invitation !== 'string' || invitation.length < 32)
        throw new FormatError('a valid invitation is required')
    if (typeof password !== 'string' || password.length === 0) throw new FormatError('password required')
    if (!store?.create || !store?.remove) throw new FormatError('a key store is required')
    requireApi(api)

    const rsa = await keyVault.generateRsaKeyPair()
    const signing = await signatures.generateSigningKeyPair()
    const rsaJwk = await keyVault.exportRegistrationJwk(rsa.publicKey)
    const signingJwk = await keyVault.exportRegistrationJwk(signing.publicKey)

    const stagedId = crypto.randomUUID()
    const staged = {
        version: VAULT_RECORD_VERSION,
        user_id: stagedId,
        phase: 'staged',
        rsa_private_blob: await keyVault.exportPrivateKeyEncrypted(rsa.privateKey, password, 'rsa'),
        signing_private_blob: await keyVault.exportPrivateKeyEncrypted(signing.privateKey, password, 'ecdsa'),
        rsa_public_jwk: rsaJwk,
        signing_public_jwk: signingJwk,
        rsa_key_id: null,
        signing_key_id: null,
        challenge_id: null
    }
    await store.create(staged)

    let loginSent = false
    let account
    try {
        const challenge = await api.requestAnonymousChallenge({ invitation, rsa_jwk: rsaJwk, signing_jwk: signingJwk })
        const bytes = checkChallenge(challenge, { mode: 'enrol', rsaJwk, signingJwk }, now())
        const proof = await signChallengeBytes(signing.privateKey, bytes)
        loginSent = true
        account = await api.completeAnonymousLogin({ challenge_id: challenge.challenge_id, proof })
    } catch (e) {
        if (!loginSent) await store.remove(stagedId)
        throw e
    }

    // Past this point the account exists on the server: never discard the staged keys.
    const keyIds = account?.key_ids
    if (!isUuid(account?.id) || typeof account?.pseudonym !== 'string' || !PSEUDONYM_RE.test(account.pseudonym)
        || !isUuid(keyIds?.rsa_key_id) || !isUuid(keyIds?.signing_key_id)
        || keyIds.rsa_key_id === keyIds.signing_key_id)
        throw new FormatError('enrolment returned an unexpected account')

    const registered = validateVaultRecord({
        ...staged,
        user_id: account.id,
        phase: 'registered',
        rsa_key_id: keyIds.rsa_key_id,
        signing_key_id: keyIds.signing_key_id,
        pseudonym: account.pseudonym
    })
    await store.create(registered)
    try {
        await store.remove(stagedId)
    } catch {
        // The registered vault is safely stored; a leftover staged copy is only clutter.
    }
    return {
        account,
        userId: account.id,
        pseudonym: account.pseudonym,
        rsaKeyId: keyIds.rsa_key_id,
        signingKeyId: keyIds.signing_key_id
    }
}

/**
 * Signs a fresh challenge for an existing anonymous account.
 * @param {object} p
 * @param {string} p.pseudonym Server-generated pseudonym (kept in the vault).
 * @param {string} p.userId Account UUID from the vault; the challenge must name it.
 * @param {CryptoKey} p.signingPrivateKey Unlocked local ECDSA private key.
 * @param {CryptoKey} p.signingPublicKey Matching public key (from the unlocked vault); the challenge must carry it.
 * @param {object} p.api Functions requestAnonymousChallenge(body) and completeAnonymousLogin(body).
 * @param {() => number} [p.now] clock in ms (tests)
 */
export async function loginAnonymous({ pseudonym, userId, signingPrivateKey, signingPublicKey, api, now = Date.now }) {
    if (typeof pseudonym !== 'string' || !isUuid(userId) || !signingPrivateKey || !signingPublicKey)
        throw new FormatError('pseudonym, user ID and signing keys are required')
    requireApi(api)

    const signingJwk = await keyVault.exportRegistrationJwk(signingPublicKey)
    const challenge = await api.requestAnonymousChallenge({ pseudonym })
    const bytes = checkChallenge(challenge, { mode: 'login', signingJwk, userId }, now())
    const proof = await signChallengeBytes(signingPrivateKey, bytes)
    const account = await api.completeAnonymousLogin({ challenge_id: challenge.challenge_id, proof })
    if (account?.id !== userId || account?.pseudonym !== pseudonym)
        throw new FormatError('login returned an unexpected account')
    return account
}
