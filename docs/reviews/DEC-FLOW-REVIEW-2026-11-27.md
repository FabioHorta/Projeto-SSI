# Corrected DEC flow review ? 2026-11-27

Fabio reported Benedita's updated diagrams during owner-flow integration. All seven corrected PDF image pages were visually inspected. They describe the intended architecture, not evidence that every depicted feature is deployed.

## Incorporated corrections

- DEC1: distinguishes owner-only, direct and collective modes; fixes operation identity/encrypted bytes and handles lost responses/retries.
- DEC2: delivers encrypted encapsulations, performs AES-GCM authenticated decryption, and releases plaintext only after a valid tag.
- DEC3: binds contributions to request/session, re-encrypts for the requester, counts distinct participants and reconstructs only in the requesting browser.
- DEC4: records intent/blocks access in the same transaction, fixes a tombstone/key generation and explicitly requires preventing late key recreation.
- DEC5: separates current Authentik demo from future institutional federation and unimplemented pseudonymous authentication.
- DEC6: couples state/result durably and distinguishes pending external checkpoint anchoring from confirmed anchoring.
- DEC7: distinguishes public ingress from local management and keeps database/storage/KMS outside the public tunnel.

## Remaining clarifications

1. DEC7 should label host `127.0.0.1:8000` to container Nginx `8080`; the current drawing calls 8080 the local entry port. The host binding differs from the container listener.
2. DEC4 must retain the backup/snapshot and previously copied plaintext/key limits in its supporting text. Destroying the active Transit key alone does not prove historical copies unrecoverable. Its late-create prevention box is a requirement; a concrete quiescence/capability protocol and failure tests are still needed before deletion is enabled.
3. In DEC1, same-byte retry means the same cryptographic parts/canonical fingerprint, not identical multipart boundary bytes. A still-pending operation may continue processing under a fresh valid lease; merely returning pending forever would not complete provisioning/storage recovery.

The current owner-only integration follows DEC1/DEC2. It does not enable the sharing/deletion/pseudonymous/checkpoint features merely because they appear in the diagrams. Original and corrected PDFs were preserved without editing or moving them.

## Reviewed file identity

| File | SHA-256 |
| --- | --- |
| DEC1-corrigido.pdf | `6f8a4113ab7b34d431ae9865aa73a495ac319c19ab67a687bb8abe25e8ce9fd3` |
| DEC2-corrigdo.pdf | `bfc988c2e47503c98ab183c1edb4336654107a68d347eac54f2d6ee7b56ec713` |
| DEC3-corrigido.pdf | `02a41b9641739008152ac199626eabdcb210b270fb134c22ae2a1fdb30407c26` |
| DEC4-corrigido.pdf | `894d10b5559b667062a35fd58e303a5d0004838a6eef7189a2662e4b08bb957a` |
| DEC5-corrigido.pdf | `975d523bbc691305ce75815ff3a205cc259effaa5b540305c882fa5913268c6c` |
| DEC6-corrigido.pdf | `bae9faa4d1fefd9c118614edb54f89c7e989fafd4d9b84369b377313308143de` |
| DEC7-corrigido.pdf | `553d83b05111c0d33af1906a04b33e1f2e60901c1406f97faefcabdb2e54ef07` |
