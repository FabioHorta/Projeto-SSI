/** Closed direct-sharing policy, authenticated by the owner's signed v2 manifest. */
import { canonicalBytes } from './encoding.js'
import { FormatError } from './errors.js'
import { UUID_RE, HEX64_RE } from './params.js'
import { sha256Hex } from './signatures.js'

const fields = ['domain', 'policy_id', 'file_id', 'revision', 'owner_id', 'sharing_mode', 'total_n', 'recipients']
const recipientFields = ['participant_id', 'rsa_key_id', 'envelope_sha256']
const closed = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key))
const uuid = value => typeof value === 'string' && UUID_RE.test(value)

export function validateDirectPolicy(policy) {
    if (!closed(policy, fields) || policy.domain !== 'ssi-direct-policy-v1' || policy.sharing_mode !== 'direct'
        || !uuid(policy.policy_id) || !uuid(policy.file_id) || !uuid(policy.owner_id)
        || !Number.isInteger(policy.revision) || policy.revision < 1
        || !Array.isArray(policy.recipients) || !Number.isInteger(policy.total_n)
        || policy.total_n < 1 || policy.total_n > 10 || policy.total_n !== policy.recipients.length)
        throw new FormatError('Invalid direct-sharing policy.')
    const ids = new Set()
    for (const recipient of policy.recipients) {
        if (!closed(recipient, recipientFields) || !uuid(recipient.participant_id) || !uuid(recipient.rsa_key_id)
            || typeof recipient.envelope_sha256 !== 'string' || !HEX64_RE.test(recipient.envelope_sha256)
            || ids.has(recipient.participant_id)) throw new FormatError('Invalid direct-sharing recipient.')
        ids.add(recipient.participant_id)
    }
    if (!ids.has(policy.owner_id)) throw new FormatError('The owner must be a recipient.')
    return policy
}

export function computeDirectPolicyDigest(policy) {
    return sha256Hex(canonicalBytes(validateDirectPolicy(policy)))
}
