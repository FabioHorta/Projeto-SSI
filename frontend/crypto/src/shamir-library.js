/*  =====================================================================
 * | file: shamir-library.js                                            |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Thin validated adapter over the reviewed                |
 * |            shamir-secret-sharing library (0.0.4, Apache-2.0),     |
 * |            copied to ../vendor/ (see VENDOR.md).                  |
 * |            for the file DEK. Production path for threshold files;  |
 * |            sharing.js stays as the teaching prototype.             |
 * |                                                                    |
 * | Drafted, to review with others (fabio said yes to this, we good).  |
 * |                                                                    |
 * | What the library does and does NOT give us:                        |
 * |  - A share is 33 bytes (32 + 1). The last byte is the library's    |
 * |    own evaluation point and looked random, NOT 1..n. So the share  |
 * |    bytes are OPAQUE here and share_index is only a label we assign |
 * |    (position + 1) in the signed recipient list.                    |
 * |  - No threshold is stored inside a share. k must come from the     |
 * |    signed policy and is passed to combineDekLib. With fewer than k |
 * |    shares, or with a wrong/mixed share, the library does not fail: |
 * |    it returns wrong bytes. Detection is the job of the signed      |
 * |    share commitment (share-envelopes.js) and, last, the AES-GCM    |
 * |    tag of the content.                                             |
 * |  - Shares are not authenticated and this is not verifiable secret  |
 * |    sharing.                                                        |
 * ======================================================================
*/

import { combine, split } from '../vendor/shamir-secret-sharing/index.js'
import { AES_GCM, AES_KEY_LENGTH_BITS, DEK_LENGTH_BYTES, SHAMIR_MAX_PARTICIPANTS } from './params.js'
import { FormatError } from './errors.js'
import { validateSharingParams } from './sharing.js'

// 32-byte secret + 1 byte added by the library
export const LIB_SHARE_BYTES = DEK_LENGTH_BYTES + 1

/**
 * Splits a file DEK into n library shares, any k recover it.
 * @param {CryptoKey} dek must be extractable
 * @returns {Promise<Uint8Array[]>} n shares of 33 bytes each (opaque)
 */
export async function splitDekLib(dek, k, n) {
    validateSharingParams(k, n)
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', dek))
    try {
        if (raw.length !== DEK_LENGTH_BYTES) throw new FormatError('invalid DEK length')
        const shares = await split(raw, n, k)
        if (shares.length !== n || shares.some((s) => s.length !== LIB_SHARE_BYTES))
            throw new FormatError('unexpected library output')
        return shares
    } finally {
        raw.fill(0)
    }
}

/**
 * Rebuilds a DEK from library shares. k is the threshold from the signed
 * policy; shares do not carry it. Only the first k shares are used.
 * A wrong share does NOT fail here: it yields a different key and the content
 * decryption fails later with AuthenticationError.
 * @param {Uint8Array[]} shares
 * @param {number} k threshold from the signed policy
 * @returns {Promise<CryptoKey>}
 * @throws {FormatError} bad k, too few shares, wrong size, duplicates
 */
export async function combineDekLib(shares, k) {
    validateSharingParams(k, SHAMIR_MAX_PARTICIPANTS)
    if (!Array.isArray(shares) || shares.length > SHAMIR_MAX_PARTICIPANTS) throw new FormatError('invalid share count')
    if (shares.length < k) throw new FormatError(`need at least ${k} shares`)
    for (const s of shares)
        if (!(s instanceof Uint8Array) || s.length !== LIB_SHARE_BYTES) throw new FormatError('malformed share')

    const used = shares.slice(0, k)
    let raw
    try {
        raw = await combine(used)
    } catch {
        throw new FormatError('could not combine shares (duplicates or malformed)')
    }
    try {
        if (raw.length !== DEK_LENGTH_BYTES) throw new FormatError('shares do not hold a DEK')
        return await crypto.subtle.importKey(
            'raw', raw, { name: AES_GCM, length: AES_KEY_LENGTH_BITS }, true, ['encrypt', 'decrypt'])
    } finally {
        raw.fill(0)
    }
}
