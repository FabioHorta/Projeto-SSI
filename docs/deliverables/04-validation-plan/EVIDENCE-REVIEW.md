# Validation evidence review — 2026-12-01

The reviewed source baseline is `8e5a703`. Evidence files carry the source and runtime provenance actually recorded by their collectors. The source baseline for this document does not confer that same provenance on historical files. Results from overlapping suites are not added together.

## E1 — original evidence dated 2026-11-30

The [collection index](evidence/2026-11-30/INDEX.md) records revision `3b1cbca` with local changes at 16:47 UTC. The review covered all eleven files including that index.

| Record | Observed result and boundary |
| --- | --- |
| [Backend](evidence/2026-11-30/backend.txt) | 404 tests and 25 subtests passed; two deprecation warnings. A suite total gives breadth, not per-SR execution. |
| [Frontend](evidence/2026-11-30/frontend.txt) | 82 passing checks. Component execution and crypto fixtures cover a different scope from actual UI integration. |
| [Infrastructure](evidence/2026-11-30/infra.txt) | 78 tests, unittest exit OK. A loopback handler exception appears in the log; it is not counted as a unittest failure. |
| [Security](evidence/2026-11-30/security.txt) | 25 discovered, five skipped, 20 executed successfully. The index's “25 tests” describes discovery. |
| [Crypto gate](evidence/2026-11-30/crypto-gate.txt) · [Quality gate](evidence/2026-11-30/quality-gate.txt) | 6 crypto gate checks passed. Quality checked 161 source files for syntax and prerequisites. Neither proves applied controls end to end. |
| [Real-service E2E](evidence/2026-11-30/e2e.txt) | 25/25 owner-flow checks using disposable PostgreSQL, MinIO and OpenBao. Includes key registration, activation, byte round-trip, cross-user denial, CSRF, KE destruction and storage cleanup. |
| [Login](evidence/2026-11-30/demo-login.txt) | Recorded participating demo accounts, CSRF guard, logout and denied replay. Different run from E2, which contains a failed replay assertion. |
| [Protected envelopes](evidence/2026-11-30/demo-envelopes.txt) | Three envelopes could only be unwrapped by their respective holder and all three became unreadable after the KE was destroyed. Backup restore was outside scope. |
| [WORM](evidence/2026-11-30/demo-worm.txt) | Existing version preserved over the test: same-key duplicate, administrator deletion (including governance bypass) and shortening the one-day retention were denied. No proof of a Supabase policy or an independently managed checkpoint pipeline. |

## E2 — later browser and access-control evidence

- The [demo UI index](evidence/2026-12-01-demo-ui/INDEX.md) records owner/direct/threshold flows, pseudonymous re-login and local audit verification. The directory date is 2026-12-01 and its internal index is dated 2026-11-30. Use the dates recorded for individual runs.
- The [complete browser run](evidence/2026-12-01-complete-demo/results.json) records owner/direct round-trips, rejection of modified content, 2-of-3 and 3-of-3 opening with sub-threshold denial, and continuity of the pseudonymous identity. It records **FAIL** for “Old application cookie cannot be replayed after logout”. The diagnostic in that entry is an assertion summary without a response status. Earlier retained attempts and the older login run do not settle the later failure. Treat the observed run as failed and independently verify whether the fault is in server invalidation or the harness.
- [Control results](evidence/2026-12-01-complete-demo/controls-results.json) record 14 passing controls, including current AUDITOR access, denial for USER and pseudonymous accounts, revocation reflected without logging out, bounded pagination, invitation reuse refusal, signed opening/approval rejection and collective deletion approval thresholds. [HTTP status trace](evidence/2026-12-01-complete-demo/http-statuses.json) is supplementary. The captures illustrate UI state. They carry no independent cryptographic or policy assertion on their own.

## E3 — later suites and quality

- [Backend final batch](evidence/2026-12-01-complete-demo/82-final-backend-with-audit.txt) records 425 passing tests, 25 passing subtests, two warnings and Ruff pass. [Earlier backend run](evidence/2026-12-01-complete-demo/80-backend-tests.txt) had 422 passes and lacked Ruff in its environment.
- [Final frontend and static checks](evidence/2026-12-01-complete-demo/83-final-frontend-static-checks.txt) records 99/99 frontend tests and 6/6 crypto-gate cases, plus ESLint, crypto contract, source checks and Ruff. Bandit timed out. [Earlier offline checks](evidence/2026-12-01-complete-demo/81-offline-checks.txt) were also a partial batch with five security skips and no completed Bandit verdict. These later logs do not establish a fresh run over the final documentation commit.

## E4 — later audit, KMS, cryptographic and deletion evidence

- [Disposable tampering check](evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt) verifies a five-record positive control, detects altered content and detects a missing intermediate event. The deliberate invalid inputs produce expected verifier failures. There is no live test of truncation against an independently held checkpoint in this file.
- [Live chain verification](evidence/2026-12-01-complete-demo/86-live-audit-chain.txt) and the [signed checkpoint document](evidence/2026-12-01-complete-demo/86-audit-checkpoint.json) record local chain and signature verification, including a later 890-record verification. They establish the recorded local verification with the supplied key. They do not establish independent administration, freshness or source event completeness.
- [KMS, envelope and WORM checks](evidence/2026-12-01-complete-demo/85-kms-envelopes-worm.txt) preserve two failed preliminary assertions and the later passing assertions, including 3/3 unreadable envelopes and retained WORM object bytes. These outcomes do not show provider-independent trust. [Adversarial crypto](evidence/2026-12-01-complete-demo/87-adversarial-crypto.txt) records 24/24 offline synthetic cases with positive controls, across bit changes, mismatched key/version/context and forwarded-share binding. It does not show live revocation or backup behavior.
- [Shared deletion](evidence/2026-12-01-complete-demo/88-shared-deletion-completed.txt) records two successful checks of terminal state, KE destruction and absent ciphertext after approved shared deletions. It does not show recovery from backups, expiry or incomplete cleanup through all integrations.

The repository collector is [infra/collect-evidence.py](../../../infra/collect-evidence.py). This documentation review could read the original and later output but could not run the collector, which requires Docker unavailable in the review environment. Record a clean, reproducible run on the chosen final source revision when that dependency is available. The [validation plan](REPORT.md#41-daniels-audit-validation) and [handoff](../../sprints/DANIEL-HANDOFF.md) identify open acceptance cases.
