/*  =====================================================================
 * | file: params.js                                                    | 
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   This file states all of the parameters used for crypto- |
 * |            graphy purposes. Disclaimer: Do not make local varia-   |
 * |            bles in any other file. Use these variables.            |
 * ======================================================================
*/

// These values are the ones stated in the consolidated decisions document

// General purpose
export const NONCE_LENGTH_BYTES = 12
export const FORMAT_VERSION = 1
export const SHARED_FILE_FORMAT_VERSION = 2 // v2 shared (threshold) files; FORMAT_VERSION stays 1 for owner-only
export const MAX_MIME_BYTES = 127                  // ASCII
export const ENCRYPTION_ALGORITHM_ID = "AES-256-GCM" // Accepted owner-only wire identifier.


// AES constants
export const AES_GCM = "AES-GCM"
export const AES_KEY_LENGTH_BITS = 256
export const AES_TAG_LENGTH_BITS = 128
export const AES_TAG_LENGTH_BYTES = AES_TAG_LENGTH_BITS / 8
// DEK
export const DEK_LENGTH_BYTES = AES_KEY_LENGTH_BITS / 8


// RSA-OAEP contants
export const RSA_OAEP = "RSA-OAEP"
export const RSA_OAEP_MODULUS_LENGTH_BITS = 3072
export const RSA_PUBLIC_EXPONENT = new Uint8Array([0X01, 0X00, 0X01]) // web crypto requires this, 65537
export const RSA_WRAPPED_KEY_BYTES = 384

// Files
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const HEX64_RE = /^[0-9a-f]{64}$/
export const FILE_ID_LENGTH_BYTES = 16             // UUID v4 or 128 random bits
export const MAX_PLAINTEXT_BYTES = 10_485_760      // 10 MiB, checked client-side
export const MAX_CONTENT_BYTES = MAX_PLAINTEXT_BYTES + AES_TAG_LENGTH_BYTES
export const MAX_METADATA_BYTES = 16_384
export const MAX_FILENAME_BYTES = 255              // UTF-8


// Salt
export const SALT_LENGTH_BYTES = 16

// PBKDF2
export const PBKDF2 = "PBKDF2"
export const PBKDF2_ITERATIONS = 600_000

// Used hash -- SHA256
export const SHA_256 = "SHA-256"
export const SHA_256_LENGTH_BYTES = 32

// ECDSA 
export const ECDSA = "ECDSA"
export const ECDSA_CURVE = "P-256"
export const ECDSA_SIGNATURE_LENGTH_BYTES = 64 // raw r||s

// Owner deletion request lifetime. The backend rejects expires_at more than 5 min ahead of ITS clock,
// so the browser uses 4 min to leave room for clock skew and network latency.
export const DELETION_REQUEST_TTL_MS = 4 * 60 * 1000

// Shamir
export const SHAMIR_MIN_THRESHOLD = 2
export const SHAMIR_MAX_PARTICIPANTS = 10 // prototype limit
export const SHAMIR_SHARE_VERSION = 1
