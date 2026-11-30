# Current source integration and next work

Date: 2026-11-27. This is a source integration status, not a claim that the secure application is running.

## Integrated contributions

| Source | Result |
| --- | --- |
| Main baseline `5466464` | Existing infrastructure/storage/KMS/file interfaces, CI and five report drafts retained. |
| Matilde backend `c7aabe7` | FastAPI application, ORM/Alembic foundation, prototype password/JWT routes, server-side sessions/CSRF and tests merged with original history. |
| Benedita Contract `67562b6` | Branch history reconciled. Main already had the schemas/policies/contract and AI record; newer documentation and mechanical lint corrections retained in four duplicate-file conflicts. |
| Chloe frontend `993afa5` | In-memory HTML/JavaScript UI merged. Added three bounded regression tests and explicit prototype limitations. Removed only its empty CSS placeholder and corresponding link. |
| Alessandra crypto `33e9c46` | Selected crypto library/test sources imported with documented integration corrections. Original 26 cases, seven new contract regressions and three UI mock cases pass. JS output passes Python schema/JCS/signature verification. Shamir remains an isolated phase-2 prototype; no deletion or live UI/API binding is claimed. [Review/provenance](../reviews/CRYPTO-INTEGRATION-2026-11-27.md). |
| Backend completion after `7f05408` | Fabio-authorised AI increment adds OIDC, trusted public-key versions, encrypted persistence, real file-service assembly and safe defaults. [Implementation/gates](../../backend/docs/BACKEND-COMPLETION.md), [validation](../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md). Human review remains pending. |

The original source merge was isolated from main and retained teammate history. The later backend increment was also prepared separately. Its migrations/tests ran only against a dedicated disposable PostgreSQL; no project database/service/credential was changed and no public application was deployed. No automatic commit or push is included.

## Integration adjustments and validation

- Backend dependencies keep their reviewed versions; `uvloop` is excluded on Windows because that package is Unix-only. Linux still installs the pinned version.
- Frontend tests check empty mock-login handling, literal rendering of an adversarial filename and local logout. The fake DOM is not a browser or proof of complete XSS resistance.
- Latest completion check: 355 backend tests and 24 subtests passed, including the previously unexecuted PostgreSQL auth/session modules and new repository concurrency/grant checks. Fresh Alembic upgrade passed on a disposable PostgreSQL 17 instance.
- 67 infrastructure tests passed; 25 security tests ran (24 passed, one Windows symlink-privilege skip). Actual scanner exception tests ran.
- Syntax/test prerequisites, Ruff, ESLint and configured high-severity/high-confidence Bandit checks passed. Three frontend tests and six gate-regression fixtures passed. Dependency consistency and Python advisory audit passed at validation time.
- Docker was available for the completion run: the Linux backend image built and its non-root user was checked. Actual application startup with configured Authentik/MinIO/OpenBao, public ingress and complete browser flow remain unverified. CI retains real disposable database tests; it was not weakened to match local availability.

## Next integration work by owner

| Owner | Remaining work |
| --- | --- |
| Matilde | Review the implemented OIDC `/auth/callback`, key registration, migrations and cookie/file router binding. Jointly configure/test the real Authentik client and deployment. Password/JWT source is isolated behind an explicit disabled-by-default flag. |
| Alessandra | Review imported AES-GCM/RSA/ECDSA/key-protection modules and integration corrections with Chloe. Confirm browser KDF choices and actual browser/key-registration interoperability. Choose a reviewed Shamir implementation and authenticated sharing format; deletion remains future work. |
| Fábio | Review the implemented persistent repository/service and existing-key-only wrapping. Integrate the separate reservation-aware KE provisioner handoff, actual restricted runtime settings/TLS services and reviewed public/IdP networking. Image build and disposable PostgreSQL validation are complete. |
| Chloe | Connect the imported crypto primitives to the real session/CSRF/key-registration/file APIs, trusted key lookup and local encrypted key storage. Replace mock file actions and implement pending/retry/error behaviour. |
| Dani | Review the shared audit writer now transactionally used by OIDC, key registration and file activation/failure. Finalise verifier/format/external checkpoints and independent negative/security evidence. Confirm unpublished work with an actual handover. |
| Benedita | Review cross-component contracts/diagrams and coordinate human review of all reports, keeping full-design and implementation status separate. |

`app/main.py` now wires the owner-only service/router with real persistence and cryptographic verification. Auth/key bodies have a 16 KiB bound and file routes retain the approved 12 MiB receipt-time/per-part parser limits. The new encrypted-file table defaults to PENDING; legacy plaintext rows are not served. Missing runtime configuration or KE provisioning never creates false upload success. A full live browser encrypted-upload demonstration is still pending.

Full assignment design still includes direct/threshold sharing, pseudonymous authentication, cryptographic deletion and externally verifiable audit. See [reports](../deliverables/README.md), [accepted baseline](../architecture/DECISIONS.md) and [historical reasoning](../history/README.md).


## Shared HTTPS authentication update ? 2026-11-27

The isolated authentication-only demonstration now passes automated browser login/logout and human confirmation. Infrastructure validation passed 80 tests. This does not expose file operations. See `infra/SHARED-HTTPS-DEMO.md`, `docs/reviews/SHARED-HTTPS-DEMO-VALIDATION-2026-11-27.md` and the corresponding Fabio AI interaction record for scope and limitations.


## Owner-only browser integration ? 2026-11-27

The owner UI now has real API/session/CSRF, encrypted IndexedDB keys and signed registration recovery, AES-GCM/RSA/ECDSA upload/download and exact-byte pending retry. A separate provisioner consumes projected durable reservations with bounded leases/cooldown; the web runtime never receives its credential. The new migration is d63f204b18e9.

Validation: 375 backend tests +24 subtests on disposable PostgreSQL, 46 JS/gate cases, and a real isolated Chromium/PostgreSQL/MinIO/Transit owner flow including cross-user/tampering/logout negatives. [Evidence](../reviews/OWNER-FLOW-INTEGRATION-VALIDATION-2026-11-27.md), [local test command](../../integration/owner-flow/README.md).

The public endpoint remains authentication-only. The local browser file fixture starts from a synthetic session and uses HTTP loopback for the browser leg; it does not establish joined public HTTPS/OIDC/files. An isolated persistent HTTPS file deployment/client/trust validation remains the next deployment step. Chloe/Alessandra review the UI/vault/crypto connection, Matilde the lookup/migration and sessions, Fabio the separate worker/permissions/deployment, Dani the negative/audit evidence, and Benedita the diagrams/contracts. Sharing/deletion/pseudonymous auth/checkpoints remain separate.

Benedita's seven corrected diagrams were visually reviewed; [remaining clarifications](../reviews/DEC-FLOW-REVIEW-2026-11-27.md) concern host-versus-container port labelling and conditional deletion/late-create guarantees. PDFs were preserved.
