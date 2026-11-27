/*  =====================================================================
 * | file: encoding.js                                                  | 
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   This file includes dependency-free and small helpers to |
 * |            move data between bytes, text and JSON in one agreed    |
 * |            way. Signatures, hashes and Aditional Authenticated     |
 * |            Data (AAD) only work if the browser and the backend pro-|
 * |            duce exactly the same bytes so everything that crosses  |
 * |            a boundary goes through this file.                      |
 * ======================================================================
*/

import { FormatError } from './errors.js'

// To do the UTF-8 text <-> bytes conversions
const encoder = new TextEncoder()

/* fatal true makes the encoding throw on invalid UTF-8 instead of silently
 * replacing bad bytes with U+FFD. Silent repair would let two different 
 * byte strings decode to the same text.
*/
const decoder = new TextDecoder('utf-8', { fatal: true })

/* utf8Encode: convert text to UTF-8 bytes.
 * It is used for passwords, JSON and anything to hash or sign.
*/
export const utf8Encode = (s) => encoder.encode(s)

/* utf8Decode: convert UTF-8 bytes to text.
 * Throws (TypeError) if the bytes are not valid UTF-8.
*/
export const utf8Decode = (b) => decoder.decode(b)

/**
 * Converts bytes to an unpadded base64url string.
 * Uses '-' and '_' instead of '+' and '/', and drops the trailing '='
 * signs, so the result is safe in URLs, JSON and filenames.
 * @param {Uint8Array} bytes 
 * @returns {string}
 */
export function toBase64Url(bytes) {
    let binary = ''

    // Conversion is done in chunks because spreading a huge array into 
    // String.fromCharCode would exceed the engine's argument limit on
    // large files.
    for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/**
 * Convert from an unpadded base64url string into bytes. It is STRICT 
 * on purpose.
 * Rejects: padding, characters outside of the base64url alphabet,
 * impossible lengths, and any string that does not re-encode to exactly
 * itself. 
 * The reason it is so strict is because a lenient decoder lets several
 * different strings mean the same bytes, which breaks the "same bytes
 * encode into the same hash or signature" and opens rooms for tricks
 * such as smuggling data in unused trailing bits.
 * 
 * @param {string} str 
 * @returns {Uint8Array}
 * @throws {FormatError} if the string is not canonical base64url
 */
export function fromBase64Url(str) {
    // length % 4 === 1 can never occur in valid base64 (one leftover char
    // cannot encode a whole byte).

    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 == 1) {
        throw new FormatError('invalid base64url')
    }

    // atob() only understands the standard alphabet and padding, so 
    // we translate it back first.
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + "=".repeat((4 - (str.length % 4)) % 4)
    const bin = atob(b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++)
        out[i] = bin.charCodeAt(i)

    // round-trip check: catches non-zero unused trailing bits (like AB instead of AA)
    if (toBase64Url(out) !== str)
        throw new FormatError('non-canonical base64url')
    return out
}

// Hex and byte helpers ----------------------------------------------------

/**
 * Converts bytes to a lowercase hexadecical string (2 characters per byte).
 * It is used for SHA-256 digests (64 chars) and key fingerprints, which the
 * contract requires in lowercase hex. 
 * @param {Uint8Array} bytes
 * @returns {string} 
 */
export function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}


/**
 * Joins byte arrays end to end into one new array, where no length prefixes
 * are added.
 * It is useful for building layouts such as version | nonce | ciphertext.
 * Only safe for fixed-length parts, so if variable-length parts are used.
 * different inputs can produce the same joined bytes.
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
/** Canonical JSON.
 * The same object can be written as a JSON in many ways (key order, whitespace)
 * It is harmless for reading but fatal for signatures and hashes, because they 
 * cover the exact bytes.
 * By using canonical JSON we write objects in only one fixed way, so the browser
 * and the backend always agree.
 * It is used for the signed manifest, the AAD, the hashed metadata envelope and
 * the private-key blob's AAD.
*/
// -----------------------------------

/**
 * Converts an object into the canonical JSON string.
 * Rules (a subset of RFC 8785/JCS that covers all our schemas):
 * -> object keys are sorted by UTF-16 code units (JS default sort), recursively
 * -> no whitespace
 * -> strings are escaped as in JSON.striginfy, which is what JCS specifies
 * -> numbers: only safe integers are allowed. Floats are rejected, because their
 *    text form differs between languages. Decimals must be put in strings instead.
 * -> allowed types: string, integer, boolean, null, array, object
 * Undefined values are rejected explicitly as JSON.stringify would silently drop
 * them. Therefore, signing an object could ignore a whole field.
 * 
 * ! NOTE: This is our own implementation of the subset.
 * The backend uses the rfc 8785 library; the shared test vectores must keep proving
 * they agree.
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
            // 1. canonicalize each element in arrays and keep the order. Array order is data
            //    so it must never be sorted.
            if (Array.isArray(value)) {
                for (let i = 0; i < value.length; i++)
                    if (!Object.hasOwn(value, i)) throw new FormatError('sparse canonical array')
                return '[' + value.map(canonicalize).join(',') + ']'
            }
            const prototype = Object.getPrototypeOf(value)
            if (prototype !== Object.prototype && prototype !== null)
                throw new FormatError('only plain JSON objects are allowed')

            // 2. sort the object's keys by utf-16 code units. 
            const keys = Object.keys(value).sort()

            return '{' + keys.map((k) => {
                if (!k.isWellFormed()) throw new FormatError('invalid Unicode property name')
                // fail loudly when there's an undefined field
                if (value[k] === undefined)
                    throw new FormatError('undefined value in canonical object')

                // "key":value, with the value canonicalized recursively
                return JSON.stringify(k) + ':' + canonicalize(value[k])
            }).join(',') + '}'

        }
        default:
            throw new FormatError("unsuported type in canonical object")
    }
}

/**
 * Converts the object to canonical JSON as UTF-8 bytes. This is the form
 * that is actually hashed, signed or passed as AAD.
 * @param {*} value 
 * @returns {Uint8Array}
 */
export const canonicalBytes = (value) => utf8Encode(canonicalize(value))
