# Integration handover: 2026-11-26

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

## Evidence and ownership

- Benedita's Contract branch 67562b6: imported schemas.py, permissions.py, package initializer, test_file_policies.py and OWNER-ONLY-CONTRACT.md verbatim. Her 21 tests passed locally. These modules are her contribution, not newly authored by Fabio/AI.
- Matilde's backend branch e3a9076: session maintenance/integration updates are available. No OIDC implementation or durable upload-operation model is present in that reviewed reference. Do not overwrite her config/db/models/migration history.
- Fabio's storage/KMS/operator code is still local and uncommitted. The provisioning ACL was corrected and the interrupted synthetic key cleaned. Live workload validation passed: actual adapters provision/wrap/unwrap; unsafe creation, export, rotation, deletion and privilege escalation are denied. Temporary administrative root access was revoked immediately after testing. Recovery shares still require independent custody.

## Confirmed OIDC paths/origins

- Shared demo origin: https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev
- Shared callback: https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev/auth/callback
- Matilde's local callback: http://localhost:8000/auth/callback
- Exact Strict-mode localhost redirect validation passed against the installed Authentik 2026.8.6 serializer. This does not register a provider or verify session-cookie/browser behavior.

The shared origin currently serves only an isolated hello-world page, verified HTTP 200. It is not the integrated app and does not implement /auth/callback. No database/storage/KMS/admin endpoint is tunneled. The IdP is still private: browser/backend reachability and a reviewed public login/discovery route remain necessary for shared OIDC. Do not expose the whole Authentik admin interface to solve that dependency.

## Still needed for actual file activation

Recovery update: Fabio's UploadCoordinator now implements the upload coordination method against mandatory ports; see [recovery runbook](../../../backend/UPLOAD-RECOVERY.md). Client-assisted retries and fault scenarios are tested with explicit test doubles. Matilde/Fabio still supply the persistent repository/fencing and reservation-aware wrapping gateway, Alessandra real verification, and Dani/Matilde atomic audit/activation. No production FileService or router binding has been added.

Storage transport update: native MinIO TLS is active with the original data volume. Host and Docker-network HTTPS checks, wrong-CA/hostname denial and restricted S3 synthetic tests passed. See [TLS runbook](../../../infra/MINIO-TLS.md). Matilde still needs to integrate MINIO_CA_BUNDLE/HTTPS settings into the existing app; the public CA alone goes to the backend, never server/CA private keys. Legacy HTTP provisioning/persistence scripts now refuse this active TLS deployment. The compared pre-transition bucket was empty.

1. Matilde's migration/model support: encrypted metadata/manifest/signature/key versions, explicit pending/failed/active states, durable owner-scoped upload operation/fingerprint and unique file/revision reservation. Existing plaintext filename/MIME columns and default ACTIVE are not the accepted encrypted owner-only upload model.
2. Versioned trusted RSA/ECDSA key registration and Alessandra's actual signature/JCS/hash verification, not schema validation alone.
3. Dani's shared durable audit interface, coordinated with activation transactions.
4. A concrete request-scoped file service/repository binding. The router factory must have no unauthenticated, in-memory or cryptography-skipping production default.
5. Config/network wiring: same existing Settings/DB engine, restricted database/S3 values, public KMS CA and runtime AppRole only. Provisioner and recovery credentials never enter the normal backend container.

Messages being sent do not count as implemented dependencies or approved handovers. Record actual replies/branch changes before claiming an integrated secure demo.
