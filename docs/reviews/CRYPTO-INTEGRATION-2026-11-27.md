# Alessandra crypto source integration

Date: 2026-11-27. User instruction: “podes puxar as cenas da alessandra que estao finalizadas”. Remote references were fetched without changing main or publishing anything. Source: `origin/crypto` at `33e9c4670f08c2d88738a17e8b25802046ae97af` (Alessandra, “Remaining crypto files + tests”). Integration was prepared in an ignored isolated worktree with a byte/hash snapshot of the 48 existing local backend/documentation changes.

## Selected contribution

Imported the seven modules under `frontend/crypto/src`, their README, `frontend/tests/crypto.test.js` and the frontend package manifest. No stale backend/authentication files or the empty `backend/app/crypto/verification.py` placeholder were imported. This is selective source integration, not a claim that the full remote branch history has been merged or that every phase-2 feature is complete. Original author/license headers are retained.

The unmodified new contribution passed its **26 Node tests**. Earlier syntax/Base64url/concatenation/nonce defects at `40b8655` are corrected in this newer commit. The original suite alone did not reveal the contract mismatches below.

## Necessary integration corrections

| Finding | Correction and evidence |
| --- | --- |
| Repository gate used `fromBase64URL`, module exports `fromBase64Url` | Corrected the gate and its fixture to the actual export; all rejection/parameter assertions remain mandatory. |
| Canonicalization accepted invalid surrogate strings and sparse arrays | Reject malformed Unicode in values/property names, sparse arrays and non-plain JSON objects. Existing valid UTF-8/emoji and dense arrays remain supported. |
| Metadata used `version`, backend requires `format_version` | Corrected before metadata hashing/manifest signing, with closed-envelope and size validation. This is not a late HTTP rename. Private-key backup blob format is separate. |
| Manifest accepted non-UUID owner/key references, revision >1 and equal nonces | Enforce the existing backend owner-only rules. Original fixtures now use server-style UUIDs; signature tampering is still tested with a different valid owner UUID. |
| SPKI fingerprints documented as registration key IDs | Added minimal public-JWK export matching the backend closed schema. SPKI fingerprints remain local utilities; server-returned UUIDs identify trusted versions. No registration HTTP or identity bypass was added. |
| Plaintext metadata allowed control characters/empty MIME | Reject these values consistently with the accepted plaintext schema. |
| Shamir accepted forged threshold/index headers | Validate received threshold/count/index/duplicates within the prototype limits; correct the claim that compatible mixed sets are detectable. The custom primitive remains experimental and unbound to application policy. |
| One unused destructured test variable | Preserve the missing-field assertion with an explicit field deletion; no lint exemption. |

Seven grouped integration regressions **failed before correction**, then passed. These source/test changes are Fabio's declared AI-assisted corrections over Alessandra's contribution, not attributed to her as independent human review.

## Verification boundary

- **36 frontend tests passed:** 26 contributed cases (with necessary contract fixture updates), seven integration regressions and three existing UI mock tests. Six independent quality-gate fixtures also passed.
- Actual JavaScript Web Crypto output passed Python closed upload/public-JWK schemas, exact RFC 8785 canonical-byte comparisons, all signed hashes and trusted-key ECDSA verification in `test_javascript_crypto_interop.py`. Only public material, encrypted bytes and signatures cross the synthetic subprocess boundary.
- The Python CI job explicitly installs Node 24 for this cross-language test. No new npm dependency is needed. Lint, source prerequisites and the configured crypto gate must pass before copying the reviewed source to main.
- **291 offline backend tests and 24 subtests passed**, including the new interoperability case. The 65 PostgreSQL-dependent cases were excluded explicitly for this frontend increment; their prior 355-test backend run remains dated evidence, not a new database run.
- ESLint, Ruff, source/test prerequisites, the active crypto contract gate and six gate fixtures passed. The 25 security/gate tests ran with the actual scanner (24 passed, one Windows symlink-privilege skip). A Git-selected current-source Gitleaks scan reported no leaks; no exceptions were added.
- Focused read-only AI review found and rechecked the corrected integration issues; it independently ran the 36 frontend tests. Human specialist acceptance is still pending.

No claim of live browser/API login-upload-download, actual IndexedDB key-vault UI, trusted-key retrieval, authenticated sharing, reviewed production Shamir, or cryptographic deletion is made. The server's existing registered-key verification remains authoritative. Course alignment for any unconfirmed browser password/KDF parameters still needs Alessandra/Benedita's explicit review.

The shared HTTPS login demonstration remains the next integration task: Authentik was started and checked locally, but no OAuth provider existed and no public project tunnel was activated during this source import.
