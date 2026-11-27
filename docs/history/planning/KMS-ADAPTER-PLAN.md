# Backend KMS adapter increment

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Fabio approved implementing kms.py. Scope: restricted Transit client and isolated tests, not administrative provisioning/deletion or root revocation.

Interface: TransitKms(endpoint, token, ca_file, timeout=10).wrap(file_id, rsa_wrapped_key) -> Transit ciphertext string; unwrap(file_id, ciphertext) -> 384-byte RSA ciphertext. Require Python UUID identifiers and HTTPS with explicit CA/token. Use standard-library HTTPS, no new backend dependency or second Settings class. Derive Transit key names as file-<UUID>; keys must already exist.

Only RSA-3072 owner wrappers are supported in this increment: decoded 384-byte values, not plaintext DEKs/shares. The API's 512-character unpadded base64url wrapper is decoded before wrap and encoded after unwrap by the caller. Transit uses standard base64 internally. Neither byte length nor this module can prove a value is a valid RSA ciphertext; caller signature/hash/key-registration checks remain mandatory.

Timeout is 10 seconds per socket operation, not a whole-request deadline. No automatic retries, ambient credentials, proxies or redirects. Bound response reads to 16 KiB and Transit-envelope inputs to 4096 characters, conservative guards well above a 384-byte value's encrypted envelope. HTTPS errors and malformed service responses fail closed as safe KmsUnavailable errors; caller input errors are ValueError. No silent fallback to unprotected persistence/activation.

- [x] Add tests for exact wrapped-key size, UUID names, base64 conversion, secure transport, bounded/closed responses and safe failures; observe initial failure.
- [x] Implement backend/app/kms.py and English integration guide without editing Matilde's configuration.
- [x] Test the actual module inside a digest-pinned temporary Python container attached only to the internal KMS network, with only module/test files and public CA mounted read-only. Send the scoped test token via binary stdin.
- [x] Use administrative operator tooling only to create/delete synthetic keys and scoped test credentials; test round trip, wrong file/key and failure after synthetic key destruction. Remove synthetic resources.
- [x] Record results and remaining real token issuance/provisioning/API integration work. Do not execute the blocked bootstrap-root retirement.

Actual local integration passed on 2026-11-25. A regression test additionally exposed an HTTP-error body-close failure leaking its OSError detail; the error cleanup was sanitized. Final checks and limitations are recorded in backend/KMS.md and the AI interaction record. Bootstrap retirement was not attempted by this increment.

Reference: [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/). No claim of browser encryption, independent custody, real-file deletion or full API integration.
