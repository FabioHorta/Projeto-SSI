/** Browser helpers for the backend's signed anonymous login protocol. */
import { ECDSA_SIGNATURE_LENGTH_BYTES } from './params.js'
import * as keyVault from './key-vault.js'
import * as signatures from './signatures.js'
import { fromBase64Url, toBase64Url } from './encoding.js'
import { FormatError } from './errors.js'

/**
 * Creates an anonymous account with an invitation and returns its generated keys.
 * The caller must persist the private keys using the existing encrypted key vault.
 * @param {object} p
 * @param {string} p.invitation One-time invitation from the backend.
 * @param {object} p.api Functions requestAnonymousChallenge(body) and completeAnonymousLogin(body).
 */
export async function enrollAnonymous({ invitation, api }) {
    if (typeof invitation !== 'string' || invitation.length < 32)
        throw new FormatError('a valid invitation is required')
    if (!api?.requestAnonymousChallenge || !api?.completeAnonymousLogin)
        throw new FormatError('anonymous authentication API is required')

    const rsa = await keyVault.generateRsaKeyPair()
    const signing = await signatures.generateSigningKeyPair()
    const rsaJwk = await keyVault.exportRegistrationJwk(rsa.publicKey)
    const signingJwk = await keyVault.exportRegistrationJwk(signing.publicKey)
    const challenge = await api.requestAnonymousChallenge({ invitation, rsa_jwk: rsaJwk, signing_jwk: signingJwk })
    const proof = await signChallenge(signing.privateKey, challenge)
    const account = await api.completeAnonymousLogin({ challenge_id: challenge.challenge_id, proof })

    return { account, rsa, signing, rsaJwk, signingJwk }
}

/**
 * Signs a fresh challenge for an existing anonymous account.
 * @param {object} p
 * @param {string} p.pseudonym Server-generated pseudonym.
 * @param {CryptoKey} p.signingPrivateKey Unlocked local ECDSA private key.
 * @param {object} p.api Functions requestAnonymousChallenge(body) and completeAnonymousLogin(body).
 */
export async function loginAnonymous({ pseudonym, signingPrivateKey, api }) {
    if (typeof pseudonym !== 'string' || !signingPrivateKey)
        throw new FormatError('pseudonym and signing key are required')
    if (!api?.requestAnonymousChallenge || !api?.completeAnonymousLogin)
        throw new FormatError('anonymous authentication API is required')

    const challenge = await api.requestAnonymousChallenge({ pseudonym })
    const proof = await signChallenge(signingPrivateKey, challenge)
    return api.completeAnonymousLogin({ challenge_id: challenge.challenge_id, proof })
}

async function signChallenge(signingPrivateKey, challenge) {
    if (!challenge || typeof challenge.challenge !== 'string' || typeof challenge.challenge_id !== 'string')
        throw new FormatError('invalid authentication challenge')
    const bytes = fromBase64Url(challenge.challenge)
    const signature = await signatures.sign(signingPrivateKey, bytes)
    if (signature.length !== ECDSA_SIGNATURE_LENGTH_BYTES)
        throw new FormatError('invalid authentication signature length')
    return toBase64Url(signature)
}
