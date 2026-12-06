# Evidence index

Deliverable 4 cites the files below. All data is synthetic.

| Folder | What it holds | Index |
| --- | --- | --- |
| [2026-11-30](2026-11-30/) | First automated collection | [INDEX.md](2026-11-30/INDEX.md) |
| [2026-12-01](2026-12-01/) | Automated collection before the browser runs | [INDEX.md](2026-12-01/INDEX.md) |
| [2026-12-01-demo-ui](2026-12-01-demo-ui/) | Screenshots of the demo interface (storage, access denial, crypto-shredding, audit) | [INDEX.md](2026-12-01-demo-ui/INDEX.md) |
| [2026-12-01-complete-demo](2026-12-01-complete-demo/) | First complete browser run (started 02:08 UTC) plus command-line attack and audit checks (`05`, `40`–`43`, `80`–`91`) | See below |
| [2026-12-01-final-demo](2026-12-01-final-demo/) | Final browser run (started 22:02 UTC); canonical source for the browser results (`results.json`, `controls-results.json`) | See below |
| [2026-12-01-supabase-checkpoints.md](2026-12-01-supabase-checkpoints.md) | Supabase insert-only checkpoint permissions | — |
| [2026-12-03](2026-12-03/) | Final automated collection (backend, infra, security, frontend, quality gate) | [INDEX.md](2026-12-03/INDEX.md) |
| [2026-12-06-at20-ephemeral](2026-12-06-at20-ephemeral/) | AT-20 ephemeral-key substitution, live browser and unit tests | [INDEX.md](2026-12-06-at20-ephemeral/INDEX.md) |
| [2026-12-06-at09-at15-e2e.txt](2026-12-06-at09-at15-e2e.txt) | Disposable-service E2E, 90/90 (also T01, T02, T04, T13, T14, T19, T21, T25), including the AT-09 concurrent race and the AT-15 commit-failure and journal-relocation cases | — |
| [2026-12-06-t05-direct-sharing.txt](2026-12-06-t05-direct-sharing.txt) | T05 direct sharing: API on disposable services (11 checks) and client substitution tests (33/33) |
| [2026-12-06-dual-checkpoint-live.txt](2026-12-06-dual-checkpoint-live.txt) | AT-08/AT-12/T15: live dual checkpoint publication (hosted Supabase + MinIO Object Lock), Supabase denials and monitor tamper/replay cases, 19/19 (`infra/e2e-dual-checkpoint.py`) |
| [2026-12-06-t03-vault-browser.txt](2026-12-06-t03-vault-browser.txt) | T03 key vault in Edge across a restart: IndexedDB inspection, unlock, wrong password, 7 tamper cases, PBKDF2 timing, 17/17 (`infra/t03-vault-browser.py`) |
| [2026-12-06-checkpoint-schedule.txt](2026-12-06-checkpoint-schedule.txt) | SR-10/T16: publisher and monitor in 30 s loop mode, freshness alert and recovery delivered to Discord, 8/8 (`infra/e2e-checkpoint-schedule.py`) |
| [2026-12-06-t22-ruleset.txt](2026-12-06-t22-ruleset.txt) | T22: ruleset fixed to target `main`, direct push refused, deliberately invalid branch fails CI |
| [2026-12-06-t17-admin-delete.txt](2026-12-06-t17-admin-delete.txt) | T17: Supabase administrator deletes the latest checkpoint; monitor and publisher refuse, MinIO copy survives, restore from Object Lock bytes (`infra/t17-admin-delete.py`) |
| [2026-12-06-audit-ledger-review.txt](2026-12-06-audit-ledger-review.txt) | SR-14/SR-23/SR-24: live audit ledger review and secret scan |
| [2026-12-06-kms-recovery-e2e.txt](2026-12-06-kms-recovery-e2e.txt) | Disposable Raft OpenBao, 19/19: 2-of-3 unseal, rebuild from snapshot, pre/post-deletion snapshot restore, SecretID rotation and runtime-token denials | — |
| [2026-12-06-t16-freshness-alerts.txt](2026-12-06-t16-freshness-alerts.txt) | T16 baseline alerts at their thresholds (180 s stale, 300 s orphan intent, 90 s absent monitor), 7/7 | — |
| [2026-12-06-t23-tls-exposure.txt](2026-12-06-t23-tls-exposure.txt) | T23 on the live demo stack: TLS peer checks, loopback-only listeners, spoofed forwarding headers, 10/10 | — |
| [2026-12-06-t18-csp-headers.txt](2026-12-06-t18-csp-headers.txt) | T18 CSP and security headers captured from the live ingress | — |
| [2026-12-06-openbao-custody-ceremony.txt](2026-12-06-openbao-custody-ceremony.txt) | OpenBao share custody split across three people; 1 share sealed, 2 pairs unsealed, local shares deleted | — |
| [2026-12-06-t16-alert-delivery.txt](2026-12-06-t16-alert-delivery.txt) | T16 alert and recovery notice delivered to the team's Discord channel; alert only on state change | — |
| [2026-12-06-t11-oidc-cases.txt](2026-12-06-t11-oidc-cases.txt) | T11 OIDC token validation: issuer, audience, nonce, expiry, signature, algorithm confusion, state and replay, 73/73 | — |
| [2026-12-06-t24-rfc8785-vectors.txt](2026-12-06-t24-rfc8785-vectors.txt) | T24 RFC 8785 vectors: identical bytes in browser and backend, floats/surrogates/duplicates refused, 11/11 | — |
| [2026-12-06-hardening.md](2026-12-06-hardening.md) | Hardening results and dual checkpoint follow-up, including local MinIO WORM validation | — |

## The two browser runs of 2026-12-01

`complete-demo` and `final-demo` are two separate executions of the same browser script, not copies. Use `final-demo` for the browser results. `complete-demo` stays because the Appendix A observations and the command-line checks (`80`–`91`) were recorded during that run.

In `complete-demo`, `attempt-01`…`attempt-04-results.json`, `attempt-01/02-controls-results.json` and `failure-A/B/C.png` are earlier runs that each stopped at one failing step, kept for traceability. The `results.json` of this run also records one failed step; the final run passes all 26 steps.
