// Author: Alessandra. License: GPLv3.
/* Dependency-free helpers to move data between bytes, text and JSON in one agreed way. Signatures, hashes and AAD only work if browser and backend
 * produce identical bytes, so everything that crosses a boundary goes through here. */

import { FormatError } from './errors.js'

const encoder = new TextEncoder()

// fatal: throw on invalid UTF-8 instead of silently replacing bytes with U+FFFD, which would let different byte strings decode to the same text.
const decoder = new TextDecoder('utf-8', { fatal: true })

// Text to UTF-8 bytes, for passwords, JSON and anything hashed or signed.
export const utf8Encode = (s) => encoder.encode(s)

// UTF-8 bytes to text; throws TypeError on invalid UTF-8.
export const utf8Decode = (b) => decoder.decode(b)

/**
 * Bytes to unpadded base64url ('-' and '_', no '='), safe in URLs, JSON and filenames.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toBase64Url(bytes) {
    let binary = ''

    // Chunked: spreading a huge array into String.fromCharCode would exceed the engine argument limit on large files.
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/**
 * Unpadded base64url to bytes, STRICT on purpose: rejects padding, characters outside the alphabet, impossible lengths and any string that does not re-encode to itself.
 * A lenient decoder lets several strings mean the same bytes, breaking same-bytes-same-hash/signature and allowing data smuggled in unused trailing bits.
 * @param {string} str
 * @returns {Uint8Array}
 * @throws {FormatError} if the string is not canonical base64url
 */
export function fromBase64Url(str) {
    // length % 4 === 1 is impossible in valid base64 (one leftover char cannot encode a byte).

    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 == 1) {
        throw new FormatError('invalid base64url')
    }

    // atob() only understands the standard alphabet and padding, so translate back first.
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + "=".repeat((4 - (str.length % 4)) % 4)
    const bin = atob(b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++)
        out[i] = bin.charCodeAt(i)

    // round-trip check: catches non-zero unused trailing bits (AB instead of AA)
    if (toBase64Url(out) !== str)
        throw new FormatError('non-canonical base64url')
    return out
}

// Hex and byte helpers ----------------------------------------------------

/**
 * Bytes to lowercase hex (2 chars per byte); contract format for SHA-256 digests (64 chars) and key fingerprints.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}


/**
 * Joins byte arrays end to end, with no length prefixes (e.g. version | nonce | ciphertext).
 * Only safe for fixed-length parts: with variable-length parts different inputs can yield the same bytes.
 * @param  {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
export function concatBytes(...arrays) {
    const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0))
    let off = 0
    for (const a of arrays) {
        out.set(a, off);
        off += a.length
    }
    return out
}

// ------------------------------------------------------------------------------
/** Canonical JSON: one fixed way to write an object (key order, whitespace), because signatures and hashes cover exact bytes and browser and backend must agree.
 * Used for the signed manifest, the AAD, the hashed metadata envelope and the private-key blob's AAD. */

/**
 * Object to canonical JSON, a subset of RFC 8785/JCS covering our schemas: keys sorted by UTF-16 code units (recursive), no whitespace, JSON.stringify string escaping,
 * only safe integers (floats rejected: text form differs between languages; use strings for decimals), types string/integer/boolean/null/array/object.
 * undefined is rejected explicitly because JSON.stringify would silently drop it, so signing could ignore a whole field.
 * NOTE: own implementation; the backend uses the rfc 8785 library, and the shared test vectors must keep proving they agree.
 * @param {*} value
 * @returns {string}
 * @throws {FormatError} on floats, undefined, functions, symbols, etc.
 */
export function canonicalize(value) {
    if (value === null)
        return 'null'

    switch (typeof value) {
        case 'string':
            if (!value.isWellFormed()) throw new FormatError('invalid Unicode in canonical object')
            return JSON.stringify(value)
        case 'boolean':
            return value ? 'true' : 'false'
        case 'number':
            if (!Number.isSafeInteger(value))
                throw new FormatError("only safe integers are allowed")

            return String(value)
        case 'object': {
            // canonicalize each element, keep order: array order is data and must never be sorted
            if (Array.isArray(value)) {
                for (let i = 0; i < value.length; i++)
                    if (!Object.hasOwn(value, i)) throw new FormatError('sparse canonical array')
                return '[' + value.map(canonicalize).join(',') + ']'
            }
            const prototype = Object.getPrototypeOf(value)
            if (prototype !== Object.prototype && prototype !== null)
                throw new FormatError('only plain JSON objects are allowed')

            // sort keys by UTF-16 code units
            const keys = Object.keys(value).sort()

            return '{' + keys.map((k) => {
                if (!k.isWellFormed()) throw new FormatError('invalid Unicode property name')
                // fail loudly on an undefined field
                if (value[k] === undefined)
                    throw new FormatError('undefined value in canonical object')

                return JSON.stringify(k) + ':' + canonicalize(value[k])
            }).join(',') + '}'

        }
        default:
            throw new FormatError("unsuported type in canonical object")
    }
}

/**
 * Canonical JSON as UTF-8 bytes: the form actually hashed, signed or passed as AAD.
 * @param {*} value
 * @returns {Uint8Array}
 */
export const canonicalBytes = (value) => utf8Encode(canonicalize(value))
