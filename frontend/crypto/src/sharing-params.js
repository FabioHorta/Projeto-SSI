import { FormatError } from './errors.js'
import { SHAMIR_MIN_THRESHOLD, SHAMIR_MAX_PARTICIPANTS } from './params.js'

/** Shared limits for the teaching implementation and reviewed library adapter. */
export function validateSharingParams(k, n) {
    if (!Number.isInteger(k) || !Number.isInteger(n))
        throw new FormatError('k and n must be integers')
    if (k < SHAMIR_MIN_THRESHOLD || n > SHAMIR_MAX_PARTICIPANTS || k > n)
        throw new FormatError(`need ${SHAMIR_MIN_THRESHOLD} <= k <= n <= ${SHAMIR_MAX_PARTICIPANTS}`)
}
