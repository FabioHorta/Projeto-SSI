# Deep validation of the integrated source

Date: 2026-11-27. Baseline: local main `5d7335b5d72151e377f0a26f02891e962357ca8c`. Requested by Fabio: “mas faz validacao profunda”.

**Conclusion:** source organisation and the available offline checks are useful foundations, but they do not establish runtime readiness. Six reproducible defects were confirmed in the original review. **Following Fabio's explicit instruction to correct them, DV-01–DV-06 are now corrected and regression-tested locally; see section 7.** No new critical/high-severity authorisation bypass was demonstrated in the initial scope. This is a bounded code review, not a penetration-test certification or proof of absence of vulnerabilities.

The original validation operation changed documentation only. A subsequent authorised correction changed application code/tests as recorded in section 7. No services, migrations, real credential files, commit or push were involved. Specialist human review and actual runtime integration remain pending.

## 1. Scope and method

Reviewed backend authentication/session/configuration/models/migrations; owner-only schemas, router and coordinator; storage/KMS clients and operator boundaries; tracked Compose/Docker/security/CI configuration; frontend prototype; tests and current contracts. Focused read-only AI reviews supplemented the coordinating review; they are not independent human approval.

Dynamic authentication imports used the existing isolated checkout under `.tools/integration-2026-11-27`, which has no project credential files, with explicitly synthetic environment settings. App engines were not connected. Router probes injected fake databases/services. Infrastructure tests used synthetic fixtures; Docker and other services were not started. No real file/KE was uploaded, destroyed, restored or modified.

Severity in this report: **P2** = meaningful correctness/security-control defect to address before relying on that feature; **P3** = lower-impact contract/robustness inconsistency. Severity is scoped to the current prototype, not a claim of a public production exploit.

## 2. Confirmed findings

### DV-01 — P2: concurrent authentication attempts pass the throttle together

**Sources:** [login check](../../backend/app/auth/router.py:235), [failure accounting](../../backend/app/auth/router.py:277), [registration check](../../backend/app/auth/router.py:52), [registration accounting](../../backend/app/auth/router.py:70), and [limiter](../../backend/app/auth/rate_limit.py).

`check()` and `record_failure()`/`record_attempt()` are separate locked operations. The login path performs database work/password verification between them. A lock inside each method does not reserve an in-flight attempt across those calls.

**Reproduction:** construct a fresh `LoginRateLimiter`; start 12 threads for one synthetic IP/name; let each call `check()`, synchronise all threads at a barrier, then record their failed attempts. All **12 checks are accepted** before failure accounting, despite the documented five-failure per-IP/name threshold. Registration uses the same split check/accounting pattern. This is a limiter concurrency reproduction, not 12 actual password requests to a deployed service.

**Impact:** bursts exceed the intended limit and can amplify expensive password work. The already documented process-local/restart limitation is separate from this race.

**Proposed correction:** atomically check and reserve/account an attempt before expensive work; define how successful/in-flight attempts are handled. Add concurrent route/limiter tests and preserve bounded storage and clear retry semantics. **Owner:** Matilde; Daniel reviews adversarial coverage.

### DV-02 — P2: integer-only file fields accept booleans/floats

**Sources:** [metadata version](../../backend/app/files/schemas.py:123), [manifest version/revision](../../backend/app/files/schemas.py:141), and the other `Literal[1]` revision declarations.

`Literal[1]` is not sufficient to enforce the exact Python/JSON integer type. The installed Pydantic accepts equality-compatible values and normalises them to integer 1.

**Reproduction:** take synthetic `valid_upload()` from the policy tests; set manifest `format_version=True`, manifest `revision=1.0`, and envelope `format_version=True`; run `OwnerOnlyUploadParts.model_validate`. All three are accepted and produce integer `1`.

**Impact:** the closed integer-only contract is not enforced. In particular, accepting a boolean and changing it to 1 changes signed input semantics before canonicalisation. This is not a demonstrated signature forgery or authorisation bypass. JCS canonicalisation of a numeric 1.0 and schema integer-type requirements must not be conflated.

**Proposed correction:** reject non-integer types before coercion for the integer-only literals, consistently in request and response/reference schemas. Add boolean/float negative cases and keep actual integer 1 accepted. **Owner:** Benedita; Alessandra reviews signed representation.

### DV-03 — P2: database credential encoding differs between app and migrations

**Sources:** [database_url property](../../backend/app/config.py:43), [runtime URL.create](../../backend/app/db.py:7), and [Alembic consumer](../../backend/alembic/env.py).

The property uses `quote_plus`, which represents a space as `+`. SQLAlchemy URL decoding preserves that literal plus instead of restoring a space. The runtime engine separately uses `URL.create`, so the two connection paths do not behave identically.

**Reproduction:** instantiate `Settings(_env_file=None, ...)` with synthetic username/password containing spaces; parse `settings.database_url` with SQLAlchemy `make_url`. Neither credential round-trips correctly. No database connection or real credential is needed to reproduce this.

**Impact:** valid settings can work through the runtime URL constructor and fail through migrations or test helpers using the string property. Current generated/runtime credentials may avoid spaces; that does not make the property correct for all values it accepts.

**Proposed correction:** share a safe `URL.create` construction or use URL percent-encoding that round-trips these fields. Check any Alembic ConfigParser percent escaping separately. Never print a rendered credential URL in diagnostics. **Owner:** Matilde.

### DV-04 — P2: accepted session timing can expire an active session

**Sources:** [Settings validator](../../backend/app/config.py:62), [session activity refresh](../../backend/app/auth/sessions.py:88).

Settings checks idle expiry against absolute expiry but allows a touch interval larger than the idle interval. Activity is persisted only once the touch interval has elapsed.

**Reproduction:** idle timeout 30 seconds and touch interval 60 seconds pass Settings validation. With a synthetic session/fake DB, issue a read each second. Reads at seconds 1–30 succeed but do not refresh activity; the read at second 31 is denied as idle.

**Impact:** users can be logged out while continuously active for accepted configurations. The current default touch=60/idle=900 does not trigger this case; there is no demonstrated expansion of unauthorised access.

**Proposed correction:** require a touch interval safely below the idle threshold and test boundary timing/concurrency. Review whether exact idle-boundary behavior (`>` versus `>=`) matches the accepted policy. **Owner:** Matilde.

### DV-05 — P3: oversized multipart text field gives an inconsistent status

**Sources:** [Starlette multipart limit](../../backend/app/files/router.py:114), [HTTPException mapping](../../backend/app/files/router.py:135).

An oversized non-file text part can be rejected inside Starlette before the router performs its explicit per-part check. The catch then maps that rejection to generic invalid upload.

**Reproduction:** send an otherwise synthetic valid upload with a 32,769-byte `manifest` part. Without a multipart filename it returns **422 INVALID_UPLOAD**; with `manifest.json` as the filename it returns **413 PAYLOAD_TOO_LARGE**. Both paths leave the service uncalled.

**Impact:** the contract's size-error behavior depends on an incidental multipart filename. The part is still rejected and the total-body limit is not bypassed.

**Proposed correction:** consistently distinguish actual size failures from malformed multipart input using the pinned parser's supported behavior or an explicitly bounded parsing adapter. Do not turn all parser errors into 413. Add text/file-part boundary cases. **Owner:** Fabio, with Matilde for error integration.

### DV-06 — P3: some authentication database failures become generic 500

**Sources:** [registration initial lookup](../../backend/app/auth/router.py:74), [registration refresh](../../backend/app/auth/router.py:154), [login initial lookup](../../backend/app/auth/router.py:257).

Some database operations occur outside the handlers that translate `SQLAlchemyError` into safe service-unavailable responses. Other auth/session paths already perform this translation.

**Reproduction:** mount only the auth router in a test app and override `get_db` with a fake whose `scalar()` raises a synthetic `SQLAlchemyError`. With TestClient exception propagation disabled, both initial login and registration lookups return **500**, rather than the documented **503**. Registration password hashing was replaced with a synthetic return value for this isolated probe. The final refresh is a related statically observed unhandled site, not an independently executed failure case here.

**Impact:** inconsistent retry/error behavior during database outages; no bypass or credential leak was demonstrated by the probe.

**Proposed correction:** apply a consistent database-error boundary with rollback and safe fixed responses around the relevant reads/writes/refreshes. Add injected failures at each stage without treating a post-commit refresh failure as proof that creation was rolled back. **Owner:** Matilde.

## 3. Known integration blockers, not newly discovered vulnerabilities

- [app/main.py](../../backend/app/main.py) mounts authentication/session routers, not the file router. The file service, persistent operation repository, authorised wrapping gateway and durable audit activation still need real bindings.
- [Legacy file models](../../backend/app/models.py:139) still require plaintext filename/MIME and default to ACTIVE. Do not adapt the secure flow by persisting original metadata or activating before validation merely to satisfy these fields.
- The container guard intentionally blocks incomplete Settings. Source presence is not runtime readiness; production storage/KMS settings are still absent. Direct development configuration points to the project's `.env`; it must not be assumed to consume the separately prepared restricted runtime profile automatically. No contents of that file were inspected.
- OIDC, trusted versioned key registration and the pseudonymous signed-challenge protocol are not complete. Current password/JWT routes are a documented prototype. Cookie logout does not automatically revoke an independently issued JWT; retirement/isolation remains planned work.
- The frontend is a mock: identifier entry and random UUID do not authenticate; in-memory upload/delete do not encrypt, persist or perform cryptographic deletion. Its safe-rendering tests use a fake DOM, not a browser security test.
- The crypto branch was deliberately not integrated because of its previously recorded defects/empty modules. This review did not refresh remote branches or claim those findings cover unpublished changes.
- KMS recovery shares still require independent human custody. Windows deployment evidence does not establish Linux bind-mount ownership compatibility. Neither was silently changed during this review.

## 4. Organisation, duplication and potentially unused code

The main components remain separated into authentication, file policy/router/orchestration, storage, KMS and infrastructure tools. Existing `main` code was not flattened into one module during the earlier branch integration. No meaningful exact duplicate multi-statement function body was found by the bounded AST comparison (top-level Python app functions, docstrings excluded). This check does not identify semantically equivalent implementations with different structure.

A static import graph, including imported module aliases, reaches **18 of 28** app Python modules from `app.main`. The ten outside that entry graph are the seven file-package modules plus `storage.py`, `kms.py` and `kms_workloads.py`. They have tests, operator/interface use or an explicitly pending production binding. **They are not proven dead code and should not be deleted.** Static import reachability is not a complete runtime call graph.

No unused import/undefined-name lint errors were reported. The dormant integration ports, standalone operator entry points, test doubles and prepared maintenance tools require status/ownership documentation, not automatic removal. The provisional audit writer and temporary password flow have a documented retirement boundary; do not build a second incompatible audit chain while replacing them.

Minor presentation debt remains in the inherited frontend placeholders and isolated informal comments, such as the “linha nova” note in the session router. These are not security findings. Cosmetic changes should be separate from behavior fixes and must not remove explanatory security contracts to satisfy a line-count style rule.

## 5. Executed checks and limits

| Check | Observed result |
| --- | --- |
| Backend offline tests in the isolated source tree | **114 passed, 24 subtests passed**. Explicitly excluded the two PostgreSQL-dependent modules. |
| PostgreSQL-dependent test collection | **61 tests collected**, not executed. Collection alone is not validation of their behavior. |
| Infrastructure synthetic unit suite | **66 passed**. No live infrastructure changed. |
| Security suite with actual Gitleaks executable configured | **25 ran: 24 passed, one Windows file-symlink privilege skip**. All four scanner exception integration tests ran. |
| Node suites | **9 passed**: three prototype UI cases and six quality-gate fixtures. They are not application cryptography tests. |
| Source preflight | Passed for **90** source files. |
| Ruff / ESLint | Passed configured rules. |
| Bandit | No findings at the configured high-severity/high-confidence threshold. Lower-severity findings are outside this gate's result. |
| Dependency consistency | `pip check` passed for the isolated installed environment. No new vulnerability database query was made in this review. |
| Six targeted diagnostic probes | Reproduced DV-01–DV-06 offline with synthetic data as described above. They reveal gaps in the existing regression coverage. |

An existing Starlette/httpx deprecation warning remains. The current review did not build the backend image, run real PostgreSQL migrations/tests, exercise real browser/WebCrypto behavior, verify fresh live TLS/ACL/KMS state or inspect remote CI. Those limits prevent a conclusion that the secure demonstration is ready.

## 6. Recommended correction order and human review

1. Matilde: atomically reserve authentication attempts (DV-01); Benedita/Alessandra: strict signed field types (DV-02).
2. Matilde: unify database URL handling and configuration timing invariants (DV-03/04); add safe outage behavior and commit-boundary tests (DV-06).
3. Fabio/Matilde: make multipart size responses consistent without weakening malformed-input handling (DV-05).
4. Relevant owners: implement the known missing bindings/contracts; then execute the 61 real-DB tests, migrations, actual browser round trip and negative end-to-end scenarios on isolated services.

Before any fix, explain its parameters, state transitions, compatibility and tests. Confirm behavior-changing adjustments with Fabio as requested. Record the actual human review and subsequent regression evidence; no finding is marked resolved merely because a fix is proposed here.

## 7. Authorised local corrections and regression results

Fabio explicitly requested “entao corrige” after reading the findings. The purposes/behavior of the six fixes were explained before implementation. The following supersedes the earlier proposed-only status while preserving the initial evidence above.

| Finding | Applied correction | Regression boundary |
| --- | --- | --- |
| DV-01 | Atomic login reservation counts pending attempts in both bounded budgets; completion retains failures, refunds success and preserves newer failures/concurrent work. Registration checks and records under one lock. | Concurrent 12-request reservation allows five; global failures still throttle and expire; valid logins do not accumulate failures; older success cannot erase another pending request/newer failure. |
| DV-02 | Before-coercion integer guards applied to version/revision aliases, including file references. | Booleans, floats and strings rejected; existing valid integer/vector tests retained. |
| DV-03 | Settings builds one SQLAlchemy URL object reused by runtime, with lossless string rendering for migration/test consumers. | Spaces, reserved characters and Unicode round-trip without a database connection; no rendered credential URL is logged. |
| DV-04 | Settings rejects touch intervals at or above the idle timeout; defaults unchanged. | Equal/larger intervals rejected; valid shorter interval accepted. |
| DV-05 | Typed per-part byte-limit errors give 413; malformed multipart remains 422; parser resources close on rejection. | Filename/text variants both reject oversize with 413; malformed bodies remain 422; captured temporary files close. |
| DV-06 | SQLAlchemy-error boundary preserves FastAPI signatures and returns safe 503 even if rollback fails. | Initial login/register errors, rollback errors and post-commit refresh failure covered; a committed registration is not claimed to have been undone. |

Follow-up review discovered a related multipart completion defect: the pinned parser can return completed earlier parts without receiving a final boundary, omitting an unfinished file from FormData cleanup. A new regression reproduced an invalid **201** response for five valid parts followed by a truncated sixth file. The parser now requires `on_end` and closes every parser-created file if completion is missing. Both truncated cases return 422 without invoking the service, with all captured files closed. This is part of the DV-05 parsing correction, not a claim that the original six findings covered every defect.

Validation after correction: **151 offline backend tests and 24 subtests passed**, including **37 new regression cases**. Before application changes, the initial targeted run exposed 20 failures; the later truncated-part regression also failed before its fix. Configured Ruff/Bandit and syntax checks passed. Focused read-only AI reviews reran relevant cases and found no remaining blocking issue in the reviewed fixes; human review is still required.

The existing infrastructure/security suites were repeated with synthetic fixtures and the real scanner available. The **61 real-PostgreSQL tests remain unexecuted locally**; no migration, Docker build or complete browser flow was validated. The existing deprecation warning remains. Source/test files were byte-verified when copied from the isolated checkout to local main. No commit or push was performed.
