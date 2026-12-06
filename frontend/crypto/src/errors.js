// Author: Alessandra. License: GPLv3.
/* Typed errors so callers (and the UI) can show a message per error without parsing browser-specific text. All extend CryptoError. */

export class CryptoError extends Error {
    constructor(message) {
        super(message);
        this.name = this.constructor.name
    }
}

// AuthenticationError: bad tag, key, password, AAD or hash mismatch; a flag meaning "do not trust the received data".
export class AuthenticationError extends CryptoError { }

// FormatError: ill-formed input (bad base64, wrong length, invalid file ID).
export class FormatError extends CryptoError { }


// UnsupportedVersionError: version differs from FORMAT_VERSION (params.js).
export class UnsupportedVersionError extends CryptoError { }

// LimitError: file or metadata too big.
export class LimitError extends CryptoError { }