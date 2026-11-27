/*  =====================================================================
 * | file: errors.js                                                    | 
 * | module:    crypto                                                  |
 * | author:    alessandra                                              |
 * | license:   GPLv3                                                   |
 * | purpose:   This file states offers a few typed errors, so that cal-|
 * |            lers don't have to depend on browser specific wording.  |
 * |            All errors extend a base CryptoError. With this, the UI |
 * |            can just show a different message for each error without|
 * |            parsing browser text error.                             |
 * ======================================================================
*/

// The base cryptography Error class
export class CryptoError extends Error {
    constructor(message) {
        super(message);
        this.name = this.constructor.name
    }
}

/* AuthenticationError: In case the tag fails, or the key, or the password
 * or the Aditional Authentication Data (AAD) was wrong, or a hash didn't
 * match. This error works more like a flag that indicates to not trust
 * the received data.
*/
export class AuthenticationError extends CryptoError { }

/* FormatError: In case the input is illformed, such as a bad base64,
 * wrong length, or invalid file ID
*/
export class FormatError extends CryptoError { }


/* UnsupportedVersionError: For whatever version that does not match  
 * FORMAT_VERSION (params.js)
*/
export class UnsupportedVersionError extends CryptoError { }

/* LimitError: In case the file or metadata is too big
*/
export class LimitError extends CryptoError { }