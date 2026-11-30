/*  =====================================================================
 * | file: collective-policy.js                                         |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   The closed "collective policy" object of a v2          |
 * |            threshold file and its digest, as decided by Benedita.  |
 * |                                                                    |
 * | Drafted, to review with others.                                    |
 * |                                                                    |
 * |  policy_digest = SHA-256(JCS UTF-8 bytes of the complete policy),  |
 * |  as 64 lowercase hex. The policy holds neither the digest nor any  |
 * |  signature. The owner authenticates it by signing a v2 manifest    |
 * |  that contains policy_id and policy_digest (not done here).        |
 * |  Recipients must be ordered by ascending share_index, because JCS |
 * |  does not reorder arrays. k and n live here because shares from    |
 * |  the library do not carry the threshold.                           |
 * |  Checking that each RSA key belongs to its participant is the      |
 * |  backend's job.                                                    |
 * ======================================================================
*/

import { canonicalBytes } from './encoding.js'
import { FormatError } from './errors.js'
import { HEX64_RE, SHAMIR_MAX_PARTICIPANTS, SHAMIR_MIN_THRESHOLD, UUID_RE } from './params.js'
import { sha256Hex } from './signatures.js'

export const COLLECTIVE_POLICY_DOMAIN = 'ssi-collective-policy-v1'

const POLICY_KEYS = ['domain', 'policy_id', 'file_id', 'revision', 'owner_id', 'sharing_mode',
    'threshold_k', 'total_n', 'recipients']
const RECIPIENT_KEYS = ['participant_id', 'rsa_key_id', 'share_index', 'envelope_sha256', 'share_commitment']

const isUuid = (v) => typeof v === 'string' && UUID_RE.test(v)
const isHex64 = (v) => typeof v === 'string' && HEX64_RE.test(v)
const sameKeys = (obj, keys) => obj !== null && typeof obj === 'object' && !Array.isArray(obj)
    && Object.keys(obj).length === keys.length && keys.every((k) => Object.hasOwn(obj, k))

/**
 * Strict check of a collective policy (closed object, ordering, uniqueness,
 * 2 <= k <= n <= 10, owner exactly once).
 * @throws {FormatError}
 */
export function validateCollectivePolicy(policy) {
    if (!sameKeys(policy, POLICY_KEYS)) throw new FormatError('invalid policy fields')
    if (policy.domain !== COLLECTIVE_POLICY_DOMAIN) throw new FormatError('invalid policy domain')
    if (!isUuid(policy.policy_id) || !isUuid(policy.file_id) || !isUuid(policy.owner_id))
        throw new FormatError('invalid policy identifier')
    if (!Number.isInteger(policy.revision) || policy.revision < 1) throw new FormatError('invalid revision')
    if (policy.sharing_mode !== 'threshold') throw new FormatError('invalid sharing_mode')
    if (!Array.isArray(policy.recipients)) throw new FormatError('invalid recipients')
    const n = policy.recipients.length
    if (!Number.isInteger(policy.threshold_k) || !Number.isInteger(policy.total_n)
        || policy.threshold_k < SHAMIR_MIN_THRESHOLD || policy.total_n > SHAMIR_MAX_PARTICIPANTS
        || policy.threshold_k > policy.total_n)
        throw new FormatError(`need ${SHAMIR_MIN_THRESHOLD} <= k <= n <= ${SHAMIR_MAX_PARTICIPANTS}`)
    if (policy.total_n !== n) throw new FormatError('total_n does not match recipients')

    const people = new Set()
    policy.recipients.forEach((r, i) => {
        if (!sameKeys(r, RECIPIENT_KEYS)) throw new FormatError('invalid recipient fields')
        if (!isUuid(r.participant_id) || !isUuid(r.rsa_key_id)) throw new FormatError('invalid recipient identifier')
        if (!isHex64(r.envelope_sha256) || !isHex64(r.share_commitment)) throw new FormatError('invalid recipient digest')
        if (r.share_index !== i + 1) throw new FormatError('recipients must be ordered with share_index 1..n')
        if (people.has(r.participant_id)) throw new FormatError('duplicate participant')
        people.add(r.participant_id)
    })
    if (!people.has(policy.owner_id)) throw new FormatError('owner must be a recipient')
    return policy
}

/**
 * Builds the policy from the entries returned by buildShareEnvelopesLib.
 * @returns {object} validated policy (closed object)
 */
export function buildCollectivePolicy({ policyId, fileId, revision, ownerId, k, entries }) {
    if (!Array.isArray(entries)) throw new FormatError('entries must be a list')
    const sorted = [...entries].sort((a, b) => a.share_index - b.share_index)
    return validateCollectivePolicy({
        domain: COLLECTIVE_POLICY_DOMAIN,
        policy_id: policyId,
        file_id: fileId,
        revision,
        owner_id: ownerId,
        sharing_mode: 'threshold',
        threshold_k: k,
        total_n: sorted.length,
        recipients: sorted.map((e) => ({
            participant_id: e.participant_id,
            rsa_key_id: e.rsa_key_id,
            share_index: e.share_index,
            envelope_sha256: e.envelope_sha256,
            share_commitment: e.share_commitment
        }))
    })
}

/** @returns {Promise<string>} 64 lowercase hex */
export async function computePolicyDigest(policy) {
    validateCollectivePolicy(policy)
    return sha256Hex(canonicalBytes(policy))
}

/** @returns {Promise<boolean>} true if the received policy matches the digest from the trusted manifest */
export async function verifyPolicyDigest(policy, expectedDigest) {
    if (!isHex64(expectedDigest)) throw new FormatError('invalid policy_digest')
    return (await computePolicyDigest(policy)) === expectedDigest
}
