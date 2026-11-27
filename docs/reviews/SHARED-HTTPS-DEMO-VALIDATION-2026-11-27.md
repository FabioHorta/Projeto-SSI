# Shared HTTPS demo validation ? 2026-11-27

The approved authentication-only profile is running on the assigned ngrok origin. Original project data was preserved; the demonstration has a separate PostgreSQL database and dedicated non-admin identity.

## Evidence

- Infrastructure suite: 80 tests passed, including startup interruption cleanup, endpoint confirmation, static/authentication limits, secret transport and guarded rollback.
- The exact source browser smoke test completed real login and logout in isolated Chromium: both true, Secure/HttpOnly session true, IdP secure cookie flags true, failed requests empty.
- Fabio also confirmed successful login and logout in his browser. The displayed pseudonymous identifier is expected.
- Earlier scoped live probes verified public administration/file denial, upstream certificate/name verification, CSRF rejection, logout invalidation and rate limiting. Stress probes were run before inviting the human tester and were not repeated during the active session.

## Corrections found during testing

The initial shared connection cap also affected concurrent static JavaScript chunks, producing HTTP 429 and a login spinner. Static resources now have a separate budget; authentication retains its connection/rate limits. The administrator was correctly denied by the dedicated application's user binding; the dedicated demo account succeeds. Startup now checks the owned agent's exact reported origin before declaring readiness.

## Scope and remaining work

This verifies authentication, not file upload/download, sharing or cryptographic deletion. The v2 sharing/deletion proposal is separate and still requires review, including a concrete provisioning/quiescence protocol before destructive rights are granted. Live rollback was not run against the active demo. Resources remain running intentionally; no persistent volume was deleted. Secrets and private keys are excluded from source and this evidence.

## Static checks

Ruff and repository ESLint passed. An unrestricted Bandit run reported eight low-severity findings and one medium finding: explicit argument-list process execution, a password-prototype flag set to the literal false, and Uvicorn listening on all interfaces inside its unpublished container. These are reviewed intentional operations, not hardcoded credentials; the container has no host port. No global suppression was added. The repository high-severity/high-confidence gate is checked separately.

The configured high-severity/high-confidence Bandit gate passed. Gitleaks scanned the Git-selected source copy (approximately 1.47 MB) and reported no leaks; ignored local secret material was excluded.

Fresh offline backend regression: 291 tests and 24 subtests passed; three PostgreSQL-only modules were excluded from this rerun. Their earlier isolated database evidence remains dated in the backend validation record. Two dependency deprecation warnings were reported; no dependency upgrade was attempted.
