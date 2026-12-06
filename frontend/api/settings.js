// Every tunable time and limit of the browser app, in one place. Crypto parameters live in crypto/src/params.js.

export const UPLOAD_POLL_MS = 2000           // Pause between resubmits while the per-file KMS key is provisioned.
export const UPLOAD_MAX_ATTEMPTS = 15        // Resubmits before reporting the upload as still pending (about 30 s).
export const OPEN_REQUEST_TTL_MS = 4 * 60 * 1000  // Lifetime of a collective open request; approvals after it are refused.
export const DOWNLOAD_URL_REVOKE_MS = 1000   // Delay before freeing a decrypted download's object URL.
