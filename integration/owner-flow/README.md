# Isolated owner-flow integration test

This is a disposable local integration test, not a public deployment command. It starts its own PostgreSQL, MinIO and OpenBao, uses generated synthetic credentials/keys and a temporary private browser context, then removes its owned services. Existing project/shared-demo data is not migrated, reset or deleted.

## Prerequisites and command

Use Python with the pinned `backend/requirements.txt` and `backend/requirements-storage.txt` installed, Docker Desktop, Node 24 and the project's locally built MinIO/MC images. Build those images from `infra/minio/Dockerfile` and `infra/minio/Dockerfile.client` if absent; the test does not silently install/build dependencies. Playwright 1.65.1 plus its Chromium must be available in ignored `.tools/browser-tests/node_modules` (the same optional toolchain as the shared authentication browser smoke).

From the repository root, using the prepared Python environment:

```powershell
.tools/ci-tests/Scripts/python.exe integration/owner-flow/run.py --ack-loopback-test
```

The acknowledgement is mandatory: the browser/application test leg intentionally uses HTTP on loopback only. MinIO and OpenBao connections use HTTPS with an explicitly trusted short-lived local CA. There is no `ignore_https_errors` or global TLS bypass. Browser cookie security flags remain enabled. No public tunnel is opened, no system-wide CA is installed, and no password/JWT login endpoint is added.

This fixture starts from an operator-created synthetic SSO user/session in its disposable database. It does **not** exercise an institutional provider or a new OIDC login exchange. The real shared Authentik HTTPS login/logout evidence is separate. A joined HTTPS/OIDC/file demonstration remains a deployment gate.

## What it checks

- Local key creation, signed public-key registration, encrypted IndexedDB persistence and unlock after page reload.
- Encrypted upload, separate fenced KE provisioner and one completed operation/success audit event with actual PostgreSQL/MinIO/Transit. Exact-byte retry identity is separately asserted by the JS adapter/backend regression tests; the browser may or may not need a pending retry.
- Download signature/hash/context/AES-GCM checks and identical recovered bytes.
- The original synthetic document does not occur in browser POST bodies.
- Corrupted downloaded ciphertext is not released, another account receives 404, an adversarial filename stays literal text, and logout invalidates the session.

`run.py` owns the temporary lifecycle and private settings; `server.py` serves only the test application/assets; `browser.cjs` drives an isolated browser. Private settings, test certificates and screenshots never belong in source. Root/unseal material for the temporary OpenBao exists only in the test supervisor's memory; the web process receives only its restricted runtime identity, while the separate provisioner has its own role.

The test requires available memory for three short-lived services. On interruption, inspect only containers/network labelled with this run's `ssi.validation` marker; do not prune or stop other project services. The runtime queue is owner-only: a deletion-enabled lifecycle still requires the separately reviewed late-create/quiescence protocol.

The web and provisioner test processes run under the operator's OS account. Their distinct DB/KMS credentials and server-side denials are exercised, but this host fixture does not prove production filesystem/process credential isolation. A persistent deployment must mount only runtime material into the non-root web container and keep operator/provisioner material separate.
