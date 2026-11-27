# Current source integration and next work

Date: 2026-11-27. This is a source integration status, not a claim that the secure application is running.

## Integrated contributions

| Source | Result |
| --- | --- |
| Main baseline `5466464` | Existing infrastructure/storage/KMS/file interfaces, CI and five report drafts retained. |
| Matilde backend `c7aabe7` | FastAPI application, ORM/Alembic foundation, prototype password/JWT routes, server-side sessions/CSRF and tests merged with original history. |
| Benedita Contract `67562b6` | Branch history reconciled. Main already had the schemas/policies/contract and AI record; newer documentation and mechanical lint corrections retained in four duplicate-file conflicts. |
| Chloe frontend `993afa5` | In-memory HTML/JavaScript UI merged. Added three bounded regression tests and explicit prototype limitations. Removed only its empty CSS placeholder and corresponding link. |
| Alessandra crypto `40b8655` | **Not merged:** known invalid syntax, wrong nonce length, encoding/concatenation defects and empty core/test modules still fail the integration prerequisites. No source was silently fixed or discarded. |

The merge preparation was isolated from main. No remote push, service start, real credential read, database migration or public application deployment is part of this operation. The source integration becomes the local main state when the reviewed branch is fast-forwarded; historical commits remain attributable to their authors.

## Integration adjustments and validation

- Backend dependencies keep their reviewed versions; `uvloop` is excluded on Windows because that package is Unix-only. Linux still installs the pinned version.
- Frontend tests check empty mock-login handling, literal rendering of an adversarial filename and local logout. The fake DOM is not a browser or proof of complete XSS resistance.
- 114 backend tests and 24 subtests passed with synthetic settings in the isolated source tree. The two real-PostgreSQL modules were explicitly excluded locally, not skipped silently or marked passed.
- 66 infrastructure tests passed; 23 security tests ran (22 passed, one Windows symlink-privilege skip). All four actual scanner exception tests ran.
- Syntax/test prerequisites, Ruff, ESLint and configured high-severity/high-confidence Bandit checks passed. Three frontend tests and six gate-regression fixtures passed. Dependency consistency and Python advisory audit passed at validation time.
- Docker was closed; real PostgreSQL integration/migration tests and the backend image build/start remain unverified. GitHub CI retains the real database tests; it was not weakened to match local availability.

## Next integration work by owner

| Owner | Remaining work |
| --- | --- |
| Matilde | Real OIDC `/auth/callback`, trusted versioned key registration, encrypted file/upload-operation migrations and production auth/router/settings binding. Retire or isolate password/JWT prototype as agreed. |
| Alessandra | Fix existing helpers, add executable tests and implement actual AES-GCM/RSA/ECDSA/verification modules. Collective formats remain later reviewed work. |
| Fábio | Persistent repository and reservation-aware wrapping gateway against Matilde's models, actual file service/read/status binding, image/runtime configuration and joint tests. |
| Chloe | Replace mock login/file actions with real session/CSRF API and browser crypto; implement pending/retry/error behavior. |
| Dani | Durable audit writer/verifier interface, atomic audit/activation integration and independent negative/security evidence. Confirm unpublished work with an actual handover. |
| Benedita | Review cross-component contracts/diagrams and coordinate human review of all reports, keeping full-design and implementation status separate. |

`app/main.py` does not yet wire the owner-only file service/router. A merged app entry point is not a working encrypted upload. The existing 16 KiB auth middleware is already scoped to login/register; file routes need their own receipt-time total/per-part limits for the approved 12 MiB envelope. Existing models' plaintext filename/MIME and default active state must not be used to bypass the accepted encrypted pending-to-active flow.

Full assignment design still includes direct/threshold sharing, pseudonymous authentication, cryptographic deletion and externally verifiable audit. See [reports](../deliverables/README.md), [accepted baseline](../architecture/DECISIONS.md) and [historical reasoning](../history/README.md).
