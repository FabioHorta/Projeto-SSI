# Current source integration and next work

> Historical snapshot (2026-11-27). Superseded by the reports in `docs/deliverables/`, especially the [validation plan](../../deliverables/04-validation-plan/REPORT.md).

Date: 2026-11-27. This is a source integration status, not a claim that the secure application is running.

## Integrated contributions

| Source | Result |
| --- | --- |
| Main baseline `5466464` | Existing infrastructure/storage/KMS/file interfaces, CI and five report drafts retained. |
| Matilde backend `c7aabe7` | FastAPI application, ORM/Alembic foundation, prototype password/JWT routes, server-side sessions/CSRF and tests merged with original history. |
| Benedita Contract `67562b6` | Branch history reconciled. Main already had the schemas/policies/contract and AI record; newer documentation and mechanical lint corrections retained in four duplicate-file conflicts. |
| Chloe frontend `993afa5` | In-memory HTML/JavaScript UI merged. Added three bounded regression tests and explicit prototype limitations. Removed only its empty CSS placeholder and corresponding link. |
| Alessandra crypto `33e9c46` | Selected crypto library/test sources imported with documented integration corrections. Original 26 cases, seven new contract regressions and three UI mock cases pass. JS output passes Python schema/JCS/signature verification. The Shamir module (`sharing.js`) is kept as the base for collective sharing (briefly removed and restored on 2026-11-27/29); no deletion or live UI/API binding is claimed. [Review/provenance](../../reviews/CRYPTO-INTEGRATION-2026-11-27.md). |
| Backend completion after `7f05408` | Fabio-authorised AI increment adds OIDC, trusted public-key versions, encrypted persistence, real file-service assembly and safe defaults. [Implementation/gates](../../../backend/docs/BACKEND-COMPLETION.md), [validation](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md). Human review remains pending. |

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
| Fábio | Done in source, 2026-11-27 (see `backend/docs/LIFECYCLE-WORKERS.md`): KE provisioning worker, owner-only deletion state machine with KE destruction and storage cleanup (DEC4), deleter OpenBao policy definition, insert-only Supabase checkpoint uploader (DEC6). Also done: isolated file deployment with both workers and their own identities (`infra/FILE-DEMO.md`) and a real-service E2E (21/21). Remaining: Authentik staging client; restricted runtime settings/TLS and public/IdP networking; human review of the repository/service. |
| Chloe | Connect the imported crypto primitives to the real session/CSRF/key-registration/file APIs, trusted key lookup and local encrypted key storage. Replace mock file actions and implement pending/retry/error behaviour. |
| Daniel | Review the shared audit writer now transactionally used by OIDC, key registration and file activation/failure. Finalise verifier/format/external checkpoints and independent negative/security evidence. Confirm unpublished work with an actual handover. |
| Benedita | Review cross-component contracts/diagrams and coordinate human review of all reports, keeping full-design and implementation status separate. |

`app/main.py` now wires the owner-only service/router with real persistence and cryptographic verification. Auth/key bodies have a 16 KiB bound and file routes retain the approved 12 MiB receipt-time/per-part parser limits. The new encrypted-file table defaults to PENDING; legacy plaintext rows are not served. Missing runtime configuration or KE provisioning never creates false upload success. A full live browser encrypted-upload demonstration is still pending.

Full assignment design still includes direct/threshold sharing, pseudonymous authentication, cryptographic deletion and externally verifiable audit. See [reports](../../deliverables/README.md), [accepted baseline](../../architecture/DECISIONS.md) and [historical reasoning](../README.md).


## Shared HTTPS authentication update ? 2026-11-27

The isolated authentication-only demonstration now passes automated browser login/logout and human confirmation. Infrastructure validation passed 80 tests. This does not expose file operations. See `infra/SHARED-HTTPS-DEMO.md`, `docs/reviews/SHARED-HTTPS-DEMO-VALIDATION-2026-11-27.md` and the corresponding Fabio AI interaction record for scope and limitations.
