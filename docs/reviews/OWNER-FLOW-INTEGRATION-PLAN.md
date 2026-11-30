# Owner-only browser integration implementation plan

> Execute inline using superpowers:executing-plans. No automatic commit/push.

Goal: make accepted owner-only encrypted upload/download usable through real browser/API boundaries.
Spec: OWNER-FLOW-INTEGRATION-DESIGN.md, explicitly approved by Fabio on 2026-11-27.
Architecture: reuse cryptographic modules/contracts, add owner-only key lookup/recovery, separate DB/KMS provisioner and focused JS adapters/vault/UI. Use the existing isolated worktree; protect the main snapshot before copying reviewed changes.

## Constraints

No private key/plaintext DEK in API; no provisioner/root credentials in web backend; exact v1 contract and same-byte retries; no real-data deletion; no new sharing/deletion API; synthetic separated services. Public activation follows acceptance tests and scoped certificate trust.

## Tasks

- [ ] 1. Add failing lookup/worker tests, implement trusted no-store owner-key lookup and a restricted reservation-aware queue adapter. Verify projected SQL, owner/state/fence checks, skipped busy work and failures.
- [ ] 2. Add failing JS integration tests, implement session/API and encrypted IndexedDB vault with durable staged registration recovery; real crypto upload/download adapter retains exact retry bytes and denies tampering.
- [ ] 3. Add real UI entry and isolated browser tests for key unlock/upload/download/logout and malicious filenames, preserving prototype history.
- [ ] 4. Prepare isolated service profile/operator tooling and scoped runtime grants; verify fresh PostgreSQL, storage and Transit boundaries without touching original data. Do not publish incomplete profile.
- [ ] 5. Fresh source review, regressions, operations/AI evidence and main snapshot-safe copy; report any live browser trust/public activation gate honestly.

## Review focus

Response loss after registration commit; reload losing a pending upload; logout racing a slow decryption; non-owner key lookup; stale provisioner lease/unknown KMS create; incomplete or unbounded download; stored key/manifest substitution; denied dependency must never become success. Add regression tests to their owning tasks.

## Ledger

2026-11-27: Design approved. Reusing existing isolated linked worktree rather than creating another; no commits requested. Main protected snapshot recorded.

Task 1: restricted lookup/queue implemented; regression tests red then green. Real disposable PostgreSQL run: 373 tests +24 subtests passed before adding the final lookup HTTP-header test. Migration/view/cooldown and actual worker denials verified.
Task 2: four real Web Crypto/API adapter tests passed, including response-loss recovery, identical-byte retry, tampering, account switch and explicit expired registration retry.
Final review: fresh read-only review found no important/critical source issues. Minor deferred: on first lost registration response the vault selector needs page reload before recovery; durable encrypted keys remain present.
Ruling: no commits performed because Fabio requested source review and retained operator control of commits.
