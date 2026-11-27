# Fabio: remaining implementation and integration

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Updated: 2026-11-26. This plan distinguishes isolated components from a completed integrated demo.

## Confirmation rule

Before each implementation stage, explain what changes, why, the parameters, validation and teammate dependencies. Obtain Fabio's confirmation before changing code, service configuration or deployment. Updating this status document is authorized. No automatic commit, push, public tunnel switch or changes to colleagues' shared modules.

## Verified remote baseline

| Branch | Commit | Relevant state |
| --- | --- | --- |
| main | 06c33ca | Initial shared structure/infrastructure; recent Fabio modules remain local |
| backend | e3a9076 | Session/CSRF foundation; final OIDC and durable upload-operation model absent |
| crypto | e3a9076 | Same commit as backend; no delivered browser crypto implementation in this reference |
| frontend | 993afa5 | UI prototype with simulated login/file state |
| Contract | 67562b6 | Benedita's owner-only schemas, permissions and tests; imported verbatim locally |

Remote heads checked on 2026-11-26. Unpublished teammate work is not covered.

## Implemented locally

- PostgreSQL/MinIO setup, restricted database/S3 identities and private ciphertext bucket.
- Ciphertext storage adapter: UUID paths, conditional creation, bounded reads/writes and safe errors. Previous live MinIO checks used loopback.
- OpenBao TLS/internal-network deployment, restricted recovery and retirement of the initial root token.
- KMS adapter, separate runtime/provisioner AppRoles, in-memory short-lived tokens and provisioner adapter.
- Single-segment provisioner ACL within the dedicated application engine. UUID naming is enforced by code, not by the ACL.
- Live workload exercise passed: provision/wrap/unwrap, forbidden operations denied, synthetic cleanup and temporary-root revocation.
- File router factory with mandatory service/session/CSRF dependencies and bounded requests. No concrete persistent FileService yet.
- Isolated ngrok hello-world endpoint; not the actual app or callback implementation.
- Installed Authentik serializer accepts the strict localhost callback; provider registration and browser login are not established.

Latest recorded checks: 4 policy tests, 16 KMS/workload tests and 37 contract/router tests passed, plus the live workload exercise. Imported contract modules/tests retain Benedita's authorship.

## Remaining Fabio work

| Order | Deliverable | Dependencies and acceptance evidence |
| --- | --- | --- |
| 1 (completed transport stage) | TLS for backend-to-MinIO container traffic | Native TLS activated with the existing volume; trusted host/internal HTTPS, wrong CA/hostname denial and restricted synthetic S3 tests passed. The pre-transition bucket was empty. See infra/MINIO-TLS.md; actual backend container wiring remains stage 2 |
| 2 (preparation completed) | Backend image and Compose integration | Dockerfile, opt-in local profile and source/runtime/Settings guards prepared and tested; no actual image built or backend started. Requires Matilde's combined source/Settings and reviewed runtime file before activation. See backend/CONTAINER.md |
| 3 | Existing Settings and runtime wiring | Agree MinIO/KMS settings, restricted DB credentials and host/container endpoints with Matilde; no second Settings/DB engine or administrative fallback |
| 4 | Concrete FileService/repository integration | Requires reviewed models/migrations, cryptographic verification and audit interface; owner-scoped queries, KMS protection and validated durable activation |
| 5 (coordinator prepared) | Durable retries and reconciliation | Upload coordinator and 23 simulated recovery cases implemented; no blind cleanup. Real atomic reservations, fences, audit/activation and a reservation-aware wrapping gateway remain required. Client-assisted retry only; no autonomous worker. See backend/UPLOAD-RECOVERY.md |
| 6 | Authentik provider and public app entry point | Coordinate Matilde's OIDC and browser/backend IdP reachability; exact callbacks known; no administration exposure shortcut or unconfirmed tunnel switch |
| 7 | End-to-end and independent local reproduction | Owner round trip, other-user denial, tampering, CSRF, pending/retry/failure and durable audit; another member reproduces setup |
| 8 | Reviewable delivery and documentation | Accurate runbooks, AI records, human review and secret exclusion; commits/PRs only when authorized |

## Teammate dependencies

| Owner | Required implementation or review |
| --- | --- |
| Matilde | OIDC login/callback; retire/isolate prototype password/JWT login; encrypted metadata/manifest/key versions, pending/failed states and durable operation/reservation migrations; integrate router and settings |
| Alessandra | Browser crypto/key vault, signature/JCS/hash verification helpers and interoperable fixtures; trusted public-key/version interface with Matilde |
| Dani | One durable audit interface compatible with auth callers, transaction/failure semantics and independent negative tests; checkpoint work follows agreed scope |
| Chloe | Real session/CSRF API client, crypto integration, file UI and pending/retry/error handling; replace/disable mocks |
| Benedita | Review contracts/policies against actual models and crypto; resolve shared error boundaries with Matilde; coordinate integration and phase-2 sharing/deletion contracts |

Do not replace teammates' implementations. Matilde owns main.py, config.py, db.py, models.py and migrations; Benedita normative schemas/policies; Alessandra crypto; Dani audit; Chloe frontend entry/navigation.

## Security limitations and scope

- Runtime tokens: at most 1 hour; provisioner: 15 minutes; no default policy. Protected long-lived SecretIDs still require rotation.
- Provisioner can create non-exportable AES-GCM keys and enable deletion eligibility, but cannot encrypt, export, rotate, delete or administer credentials. Durable authorization must precede provisioning jobs.
- Recovery shares are still held locally; independent custody is pending. They are separate from Shamir file-sharing shares.
- Direct sharing, threshold sharing and cryptographic deletion workflows remain phase 2.
- Tests do not establish complete browser crypto, integrated upload security or destruction of snapshots/backups.

References: [handover](../reviews/INTEGRATION-HANDOVER-2026-11-26.md), [team objectives](OBJECTIVES-BY-NEXT-SPRINT.md), [ownership](TEAM-TASK-ALLOCATION.md), [AI record](../../deliverables/05-ai-usage/fabio-interactions/2026-11-26-workload-integration.md).
