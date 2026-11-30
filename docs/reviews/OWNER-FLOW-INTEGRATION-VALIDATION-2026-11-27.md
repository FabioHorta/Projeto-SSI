# Owner-flow integration evidence ? 2026-11-27

Scope: source integration and a real disposable local browser/API/database/storage/KMS flow. Public file routes are not activated. The existing shared HTTPS authentication demo remains separate and available.

## Source and checks

Added trusted owner-only public-key lookup for lost registration responses; encrypted IndexedDB vault/registration recovery; same-origin bounded session/CSRF client; real owner upload/download UI; separate projected reservation queue/provisioner and minimum DB view/column grants; forward migration d63f204b18e9 for persisted cooldown and candidate view.

A real disposable PostgreSQL run passed 373 tests and 24 subtests before the final lookup-header/worker-success tests were added; a fresh final count is recorded below after rerun. Four JS integration tests passed for lost response recovery, exact ciphertext retries, tampering/account changes, bounded API/CSRF and explicit expired registration recovery. Ruff, ESLint and configured high-confidence/high-severity Bandit passed before final packaging.

## Real browser/dependency evidence

An isolated Chromium context completed local key registration, IndexedDB reload/unlock, encrypted upload through the real backend, separate worker key preparation, actual MinIO/Transit protection, authenticated download and byte-identical recovery. The original synthetic document was absent from browser POST bodies. Follow-up real browser checks passed tampering rejection, other-user denial, literal adversarial filename rendering and logout. No original project database, KMS, bucket or credential was used.

The browser/application leg used HTTP loopback solely in this fixture; storage and KMS TLS certificates/names were verified. The fixture used a synthetic operator-issued SSO session, so this is not a joined HTTPS/OIDC/file test. Do not report it as one. Reusable source/acknowledgement: integration/owner-flow/README.md.

## Debugging and review

The test helper needed IPv4/bounded PostgreSQL connection selection, binary stdin to avoid Windows CRLF corrupting synthetic credentials, and an explicit Secure host-only browser cookie fixture. The application's cryptographic/session checks were not weakened to accommodate the helper.

A fresh source reviewer found no important/critical source findings. Deferred minor: after a lost first registration response, reload the page to refresh the vault selector before recovery. Encrypted staged keys remain durable and are not replaced. No automatic commit/push was performed.

Remaining: an isolated persistent HTTPS file profile, its dedicated OIDC client/callback/trust validation and a joined browser smoke before public activation. Sharing, pseudonymous enrolment, deletion and external audit anchoring remain separate features.

## Final regression snapshot

Fresh disposable PostgreSQL migration and full backend suite: **375 tests and 24 subtests passed**. JavaScript/crypto/prototype/gate suite: **46 passed**. Ruff and ESLint passed; the configured high-severity/high-confidence Bandit gate passed including the packaged integration helper. Two dependency deprecation warnings remain. The temporary validation database was removed. The packaged one-command browser fixture is re-executed from the main checkout before reporting it usable.
