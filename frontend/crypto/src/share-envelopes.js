/*  =====================================================================
 * | file: share-envelopes.js                                           |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Protect each Shamir share for ONE participant: the      |
 * |            share is RSA-OAEP-3072/SHA-256 encrypted to that        |
 * |            participant's registered RSA key. Every envelope is     |
 * |            exactly 384 bytes, like the owner-only DEK wrapper.     |
 * |                                                                    |
 * | Drafted, to review with others                                     |
 * |                                                                    |
 * | Design: docs/reviews/SHARING-DELETION-DESIGN.md (v2 shared files). |
 * |                                                                    |
 * |  - encryptShare / decryptShare treat the share as OPAQUE bytes, so |
 * |    they work with both sharing.js and the audited                  |
 * |    shamir-secret-sharing library. Only the two builders know the   |
 * |    layout: buildShareEnvelopes (sharing.js, teaching prototype)    |
 * |    and buildShareEnvelopesLib (library, production path).          |
 * |  - The OAEP label binds each envelope to its context (file,        |
 * |    revision, share index [, request]). An envelope moved to        |
 * |    another file/index/request fails to decrypt. The label is not   |
 * |    sent anywhere; it is rebuilt by the recipient.                  |
 * |  - A commitment lets a recipient detect a substituted share after  |
 * |    decrypting. It is NOT a verifiable-secret-sharing proof: a      |
 * |    malicious uploader could still commit to shares that do not     |
 * |    come from one polynomial.                                       |
 * ======================================================================
*/

import { canonicalBytes, toBase64Url } from './encoding.js'
import { AuthenticationError, FormatError } from './errors.js'
import {
    HEX64_RE, RSA_OAEP, RSA_WRAPPED_KEY_BYTES, SHA_256_LENGTH_BYTES,
    SHAMIR_MAX_PARTICIPANTS, SHARED_FILE_FORMAT_VERSION, UUID_RE
} from './params.js'
import { LIB_SHARE_BYTES, splitDekLib } from './shamir-library.js'
import { splitDek, validateSharingParams } from './sharing.js'
import { sha256Hex } from './signatures.js'

export const SHARE_COMMITMENT_DOMAIN = 'ssi-share-commitment-v1'

// RSA-OAEP plaintext limit: modulus bytes - 2 * hash bytes - 2 = 384 - 64 - 2
export const MAX_SHARE_BYTES = RSA_WRAPPED_KEY_BYTES - 2 * SHA_256_LENGTH_BYTES - 2

const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v)

function checkContext(ctx) {
    if (ctx === null || typeof ctx !== 'object') throw new FormatError('invalid share context')
    if (!isUuid(ctx.fileId)) throw new FormatError('invalid fileId')
    if (ctx.revision !== 1) throw new FormatError('invalid revision')
    if (!Number.isInteger(ctx.shareIndex) || ctx.shareIndex < 1 || ctx.shareIndex > SHAMIR_MAX_PARTICIPANTS)
        throw new FormatError('invalid shareIndex')
    if (ctx.requestId !== undefined && !isUuid(ctx.requestId)) throw new FormatError('invalid requestId')
    return ctx
}

/*
 * OAEP label = JCS bytes of the context. 'threshold-share' is the envelope the
 * uploader makes for each participant; 'forwarded-share' is the one a
 * participant re-encrypts to a request's ephemeral key (requestId required).
 */
function oaepLabel(ctx) {
    const label = {
        format_version: SHARED_FILE_FORMAT_VERSION,
        purpose: ctx.requestId === undefined ? 'threshold-share' : 'forwarded-share',
        file_id: ctx.fileId,
        revision: ctx.revision,
        share_index: ctx.shareIndex
    }
    if (ctx.requestId !== undefined) label.request_id = ctx.requestId
    return canonicalBytes(label)
}

/**
 * RSA-OAEP encrypts one share for one recipient key.
 * @param {Uint8Array} share opaque share bytes (1..318 bytes)
 * @param {CryptoKey} rsaPublicKey recipient's RSA-OAEP key with the 'encrypt' usage
 * @param {{fileId:string, revision:number, shareIndex:number, requestId?:string}} context
 * @returns {Promise<Uint8Array>} exactly 384 bytes
 */
export async function encryptShare(share, rsaPublicKey, context) {
    checkContext(context)
    if (!(share instanceof Uint8Array) || share.length === 0 || share.length > MAX_SHARE_BYTES)
        throw new FormatError('invalid share size')

    const envelope = new Uint8Array(await crypto.subtle.encrypt(
        { name: RSA_OAEP, label: oaepLabel(context) }, rsaPublicKey, share))
    if (envelope.length !== RSA_WRAPPED_KEY_BYTES) throw new FormatError('unexpected envelope length')
    return envelope
}

/**
 * Decrypts a share envelope. The context must be the one used to encrypt it.
 * @returns {Promise<Uint8Array>} the share
 * @throws {FormatError} wrong length / bad context
 * @throws {AuthenticationError} wrong key, wrong context or modified envelope
 */
export async function decryptShare(envelope, rsaPrivateKey, context) {
    checkContext(context)
    if (!(envelope instanceof Uint8Array) || envelope.length !== RSA_WRAPPED_KEY_BYTES)
        throw new FormatError('share envelope must be 384 bytes')
    try {
        return new Uint8Array(await crypto.subtle.decrypt(
            { name: RSA_OAEP, label: oaepLabel(context) }, rsaPrivateKey, envelope))
    } catch {
        throw new AuthenticationError('could not decrypt share envelope')
    }
}

/**
 * Commitment to one raw share: SHA-256 (lowercase hex) of the JCS bytes of
 * {domain, file_id, revision, share_index, share}. Goes into the signed
 * recipient list; the recipient recomputes it after decrypting.
 */
export async function shareCommitment(share, { fileId, revision, shareIndex }) {
    checkContext({ fileId, revision, shareIndex })
    if (!(share instanceof Uint8Array) || share.length === 0 || share.length > MAX_SHARE_BYTES)
        throw new FormatError('invalid share size')
    return sha256Hex(canonicalBytes({
        domain: SHARE_COMMITMENT_DOMAIN,
        file_id: fileId,
        revision,
        share_index: shareIndex,
        share: toBase64Url(share)
    }))
}

/** @returns {Promise<boolean>} true if the share matches the commitment */
export async function verifyShareCommitment(share, context, commitment) {
    if (typeof commitment !== 'string' || !HEX64_RE.test(commitment)) throw new FormatError('invalid commitment')
    return (await shareCommitment(share, context)) === commitment
}

/**
 * Decrypts a participant's envelope and checks it against the signed
 * commitment. Use this instead of decryptShare when the commitment is known.
 * @throws {AuthenticationError} if the share does not match the commitment
 */
export async function openShareEnvelope({ envelope, rsaPrivateKey, context, commitment }) {
    const share = await decryptShare(envelope, rsaPrivateKey, context)
    if (!(await verifyShareCommitment(share, context, commitment))) {
        share.fill(0)
        throw new AuthenticationError('share does not match its commitment')
    }
    return share
}

function checkParticipants(participants) {
    if (!Array.isArray(participants)) throw new FormatError('participants must be a list')
    const ids = new Set()
    for (const p of participants) {
        if (!isUuid(p?.participantId) || !isUuid(p?.rsaKeyId)) throw new FormatError('invalid participant')
        if (ids.has(p.participantId)) throw new FormatError('duplicate participant')
        ids.add(p.participantId)
    }
}

// Encrypts share i for participant i with share_index i + 1 and fills the
// entries; zeroes the shares afterwards. Shares are opaque here.
async function wrapShares(shares, participants, fileId, revision, checkShare) {
    try {
        const result = []
        for (let i = 0; i < participants.length; i++) {
            const shareIndex = i + 1
            checkShare(shares[i], shareIndex)
            const context = { fileId, revision, shareIndex }
            const envelope = await encryptShare(shares[i], participants[i].rsaPublicKey, context)
            result.push({
                participant_id: participants[i].participantId,
                rsa_key_id: participants[i].rsaKeyId,
                share_index: shareIndex,
                envelope,
                envelope_sha256: await sha256Hex(envelope),
                share_commitment: await shareCommitment(shares[i], context)
            })
        }
        return result
    } finally {
        for (const s of shares) s.fill(0)
    }
}

/**
 * Splits a DEK with sharing.js (teaching prototype) and builds one envelope per
 * participant. Participant i (0-based position) gets share_index i + 1, so
 * indexes are 1..n and match the share headers. The owner must be one of the
 * participants.
 *
 * Nothing here is sent anywhere; the caller puts the result into the signed v2
 * manifest / recipient list.
 *
 * @param {object} p
 * @param {CryptoKey} p.dek extractable file DEK
 * @param {number} p.k threshold (2 <= k <= n)
 * @param {{participantId:string, rsaKeyId:string, rsaPublicKey:CryptoKey}[]} p.participants 2..10
 * @param {string} p.fileId
 * @param {number} p.revision
 * @returns {Promise<{participant_id:string, rsa_key_id:string, share_index:number,
 *          envelope:Uint8Array, envelope_sha256:string, share_commitment:string}[]>}
 */
export async function buildShareEnvelopes({ dek, k, participants, fileId, revision }) {
    if (!Array.isArray(participants)) throw new FormatError('participants must be a list')
    validateSharingParams(k, participants.length)
    checkParticipants(participants)

    const shares = await splitDek(dek, k, participants.length)
    return wrapShares(shares, participants, fileId, revision, (share, shareIndex) => {
        if (share[2] !== shareIndex) throw new FormatError('share index mismatch')
    })
}

/**
 * Same as buildShareEnvelopes but with the audited shamir-secret-sharing
 * library (production path). The library's shares are opaque 33-byte values
 * whose last byte is NOT 1..n, so share_index is only a label we assign
 * (position + 1). The threshold is not inside the shares: the caller must put
 * k in the signed policy and pass it to combineDekLib when opening.
 * Returns the same entry shape as buildShareEnvelopes.
 */
export async function buildShareEnvelopesLib({ dek, k, participants, fileId, revision }) {
    if (!Array.isArray(participants)) throw new FormatError('participants must be a list')
    validateSharingParams(k, participants.length)
    checkParticipants(participants)

    const shares = await splitDekLib(dek, k, participants.length)
    return wrapShares(shares, participants, fileId, revision, (share) => {
        if (share.length !== LIB_SHARE_BYTES) throw new FormatError('unexpected share size')
    })
}
