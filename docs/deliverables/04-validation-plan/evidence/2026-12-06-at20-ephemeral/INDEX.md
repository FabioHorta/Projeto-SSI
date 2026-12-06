# AT-20 ephemeral-key substitution, 2026-12-06

Synthetic data only. Isolated file demo (`infra/FILE-DEMO.md`) at `https://localhost:18443`, fresh SSO users `ssi-file-demo-user-at204a` (A, owner and initiator) and `ssi-file-demo-user-at204b` (B, participant). A shares a file 2-of-2 with B and requests opening; before B approves, a compromised backend is simulated three ways.

| Case | Attack | Result in B's browser | Approval POSTs | Evidence |
| --- | --- | --- | --- | --- |
| 1 | `ephemeral_rsa_jwk` replaced in `shared_open_requests.payload` (PostgreSQL) | `Invalid initiator signature on the open request.` | 0 | [01-db-swap-refused.png](01-db-swap-refused.png) |
| 2 | Open request served without its signature | `Open request cannot be verified.` | 0 | [02-no-signature-refused.png](02-no-signature-refused.png) |
| 3 | Swapped key re-signed by the backend, and A's signing key replaced in the key directory | `Invalid owner signature on the manifest.` | 0 | [03-directory-swap-residual.png](03-directory-swap-residual.png) |

Case 3 is refused because A is also the file owner, so the substituted directory key breaks the manifest check. When the initiator is not the owner (three or more participants), directory substitution remains possible; this residual risk is recorded in Deliverable 2 (AT-20).

- Script: `AT20_SUFFIX=4 node integration/demo-ui/e2e-at20-ephemeral.cjs <this folder>` · results: [results.json](results.json)
- Unit regressions: [unit-adversarial-sharing.txt](unit-adversarial-sharing.txt) (`frontend/tests/adversarial-sharing.test.mjs`, 5 AT-20 cases)
