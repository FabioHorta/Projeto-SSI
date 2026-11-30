/*  =====================================================================
 * | file: sharing.js                                                   |
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   Threshold sharing of the file DEK with Shamir's secret  |
 * |            sharing: split into n shares, any k of them (k <= r)    |
 * |            recover it, fewer than k reveal nothing.                |
 * |                                                                    |
 * |    This is just an isolated PROOF OF CONCEPT (phase 2). It's a     |
 * |    small own implementation over GF(2^8) so the interface and the  |
 * |    tests can exist now. The team rule is "reviewed library, no     |
 * |    custom primitives": when the library is chosen, replace ONLY    |
 * |    splitSecret/combineShares below and keep the rest + the tests.  |
 * |                                                                    |
 * | Limits that Shamir does NOT solve (see review point R02):          |
 * |  - A share is not verifiable here. A wrong/malicious share gives   |
 * |    a wrong DEK silently; the AES-GCM tag failing later is what     |
 * |    detects it.                                                     |
 * |  - Who may request/delete is application policy, not Shamir.       |
 * ======================================================================
*/

import {
    AES_GCM, AES_KEY_LENGTH_BITS, DEK_LENGTH_BYTES,
    SHAMIR_MIN_THRESHOLD, SHAMIR_MAX_PARTICIPANTS, SHAMIR_SHARE_VERSION
} from './params.js'
import { FormatError, UnsupportedVersionError } from './errors.js'
import { toBase64Url, fromBase64Url } from './encoding.js'

// ---- GF(2^8) arithmetic (AES polynomial x^8+x^4+x^3+x+1 = 0x11b) --------------
// Addition and subtraction are both XOR. Multiplication uses log/exp tables
// with generator 3.

const EXP = new Uint8Array(512)
const LOG = new Uint8Array(256)
{
    let x = 1
    for (let i = 0; i < 255; i++) {
        EXP[i] = x
        LOG[x] = i
        let x2 = x << 1                 // x * 2
        if (x2 & 0x100) x2 ^= 0x11b     // reduce
        x = x2 ^ x                      // x * 3
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255] // avoid a modulo in mul
}

const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]]
const gfDiv = (a, b) => {
    if (b === 0) throw new FormatError('division by zero in GF(256)')
    return a === 0 ? 0 : EXP[LOG[a] + 255 - LOG[b]]
}

// ---- parameters ------------------------------------------------------------------

/**
 * Checks the sharing parameters: integers with 2 <= k <= n <= 10.
 * (The owner is one of the n participants; that is policy, enforced elsewhere.)
 * @throws {FormatError}
 */
export function validateSharingParams(k, n) {
    if (!Number.isInteger(k) || !Number.isInteger(n))
        throw new FormatError('k and n must be integers')
    if (k < SHAMIR_MIN_THRESHOLD || n > SHAMIR_MAX_PARTICIPANTS || k > n)
        throw new FormatError(`need ${SHAMIR_MIN_THRESHOLD} <= k <= n <= ${SHAMIR_MAX_PARTICIPANTS}`)
}

// ---- Shamir over bytes ------------------------------------------------------------
/* Share layout (bytes): [ version | threshold k | x | y_0 ... y_(len-1) ]
 * x is 1..n (never 0, because the secret lives at x = 0). The threshold is
 * stored inside the share so combineShares can refuse r < k instead of
 * returning garbage.
*/

/**
 * Splits a secret into n shares, any k recover it.
 * @param {Uint8Array} secret
 * @param {number} k threshold
 * @param {number} n participants
 * @returns {Uint8Array[]} n shares
 */
export function splitSecret(secret, k, n) {
    validateSharingParams(k, n)
    if (!(secret instanceof Uint8Array) || secret.length === 0) throw new FormatError('invalid secret')

    const shares = Array.from({ length: n }, (_, i) => {
        const s = new Uint8Array(3 + secret.length)
        s[0] = SHAMIR_SHARE_VERSION
        s[1] = k
        s[2] = i + 1
        return s
    })

    const coeffs = new Uint8Array(k)
    for (let b = 0; b < secret.length; b++) {
        // random polynomial of degree k-1 with constant term = secret byte
        crypto.getRandomValues(coeffs)
        coeffs[0] = secret[b]

        for (let i = 0; i < n; i++) {
            const x = i + 1
            // Horner evaluation
            let y = coeffs[k - 1]
            for (let c = k - 2; c >= 0; c--) y = gfMul(y, x) ^ coeffs[c]
            shares[i][3 + b] = y
        }
    }
    coeffs.fill(0)
    return shares
}

/**
 * Recovers the secret from at least k shares (r >= k).
 * Only the first k shares are used; extra ones are ignored.
 * @param {Uint8Array[]} shares
 * @returns {Uint8Array}
 * @throws {FormatError} too few shares, duplicate indices or incompatible/malformed headers
 * @throws {UnsupportedVersionError}
 */
export function combineShares(shares) {
    if (!Array.isArray(shares) || shares.length === 0 || shares.length > SHAMIR_MAX_PARTICIPANTS)
        throw new FormatError('invalid share count')

    for (const s of shares) {
        if (!(s instanceof Uint8Array) || s.length < 4) throw new FormatError('malformed share')
        if (s[0] !== SHAMIR_SHARE_VERSION) throw new UnsupportedVersionError('unknown share version')
    }

    const k = shares[0][1]
    validateSharingParams(k, SHAMIR_MAX_PARTICIPANTS)
    const len = shares[0].length
    if (shares.some((s) => s[1] !== k || s.length !== len)) throw new FormatError('incompatible share headers')
    if (shares.length < k) throw new FormatError(`need at least ${k} shares`)

    const indices = shares.map((s) => s[2])
    if (indices.some((x) => x === 0 || x > SHAMIR_MAX_PARTICIPANTS)) throw new FormatError('invalid share index')
    if (new Set(indices).size !== indices.length) throw new FormatError('duplicate shares')
    const used = shares.slice(0, k)
    const xs = indices.slice(0, k)

    const secret = new Uint8Array(len - 3)
    for (let b = 0; b < secret.length; b++) {
        // Lagrange interpolation evaluated at x = 0
        let acc = 0
        for (let i = 0; i < k; i++) {
            let num = 1
            let den = 1
            for (let j = 0; j < k; j++) {
                if (i === j) continue
                num = gfMul(num, xs[j])
                den = gfMul(den, xs[i] ^ xs[j])
            }
            acc ^= gfMul(used[i][3 + b], gfDiv(num, den))
        }
        secret[b] = acc
    }
    return secret
}

// ---- DEK helpers ------------------------------------------------------------------

/**
 * Splits a file DEK into n shares with threshold k.
 * @param {CryptoKey} dek must be extractable
 * @returns {Promise<Uint8Array[]>}
 */
export async function splitDek(dek, k, n) {
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', dek))
    const shares = splitSecret(raw, k, n)
    raw.fill(0)
    return shares
}

/**
 * Rebuilds a DEK from shares. A wrong share does NOT fail here: it yields a
 * different key and decryption fails later with AuthenticationError.
 * @returns {Promise<CryptoKey>}
 */
export async function combineDek(shares) {
    const raw = combineShares(shares)
    if (raw.length !== DEK_LENGTH_BYTES) throw new FormatError('shares do not hold a DEK')
    const key = await crypto.subtle.importKey(
        'raw', raw, { name: AES_GCM, length: AES_KEY_LENGTH_BITS }, true, ['encrypt', 'decrypt'])
    raw.fill(0)
    return key
}

// ---- transport ----------------------------------------------------------------------
// Shares go to participants only after being protected for them (RSA-wrapped, see
// key-vault.js). These helpers just give a JSON-safe form.
export const shareToString = (share) => toBase64Url(share)
export const shareFromString = (str) => fromBase64Url(str)
