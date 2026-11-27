# Fabio — backend completion implementation record

Date: 2026-11-27. Direct AI user: Fabio. Tool: Codex. Exact model version is not independently established in this record. Project: Perdeu-se na Cloud, SSI, UBI, 2026/27.

## Recording method and authorisation

This manually compiled record preserves implementation-related prompts and summarises responses; it is not a full automatic conversation export. No credentials are included. Portuguese quotations are verbatim; English technical prose is a summary.

**Human prompts — verbatim:** “mas neste ultimo pull ela ja nao fez isso a matilde?”, “podes fazer tu isso”, and “continua”.

**Context — summary:** after source integration and deep validation, Fabio asked whether Matilde's latest pull request already covered the outstanding backend work, then delegated that remaining implementation to the assistant. Existing sessions/models/routers and Benedita's contract were retained as the foundation. The new AI-generated increment is recorded under Fabio's role, not retrospectively attributed to Matilde.

## AI response and implementation — summary

The assistant implemented institutional OIDC Authorization Code/PKCE with `/auth/callback`, strict token/issuer/audience/nonce checks and opaque cookie sessions; authenticated RSA/ECDSA public-key registration with a signed single-use association; separate encrypted-file/upload-operation tables and migration; owner quotas, persistent retries/leases/fences; canonical bytes/signature/hash verification; and real file-service/runtime dependency assembly. The shared audit writer participates in the same database transaction as successful OIDC login, key registration and file activation/failure.

Password/JWT prototype routes now require explicit development opt-in; final `/auth/me` uses the cookie session. Settings require an explicitly selected backend-only environment instead of silently loading Docker/admin `.env`. Missing OIDC/file settings fail closed. Restricted runtime grants and a safe configuration template were prepared without applying changes to the project database or service credentials.

The server never receives a plaintext DEK or private key. Runtime KMS only protects/unprotects the RSA ciphertext under an existing per-file KE. It cannot create/recreate keys: a separate provisioner handoff remains required. Browser encryption, pseudonymous login, direct/threshold sharing, deletion, external audit checkpoints and live Authentik interoperability were not silently labelled complete.

## Corrections and critical findings — summary

Initial focused tests failed before implementation. Subsequent AI reviews identified missing resource limits for authentication/key registration and a stale-lease window after waiting for audit. The assistant added bounded bodies/JWK/proof fields, per-owner key/challenge quotas, durable OIDC state capacity and start throttling, then revalidated lease expiry after audit. It also corrected provider metadata type failures, bounded uncompressed provider reads before accumulation, safe rollback failure handling, final cookie `/auth/me`, and the persisted S3 object path.

The chosen OIDC cap (1,000 attempts), start limit (10/IP/5 minutes), key-version cap (16 individual keys) and pending challenge cap (4) are prototype operational choices. They are not claimed to come from course slides. Upload quota/lease values remain explicit operator choices within validated ranges rather than invented professor-approved defaults. Maintained Authlib/joserfc/rfc8785/cryptography libraries implement protocol/cryptographic operations; using a library does not eliminate integration risk.

## Evidence and limits

[Validation record](../../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md): 355 backend tests and 24 subtests passed using generated keys/synthetic settings and dedicated disposable PostgreSQL, including competing reservations/leases, real transactional audit rollback and temporary-role grant checks. A fresh Alembic upgrade and Linux image build succeeded; image runtime user is non-root. Infrastructure and security suites, configured lint/static checks and dependency consistency/advisory checks also passed within their stated scope.

The Python encrypted round trip performs actual AES-GCM/RSA/ECDSA but uses storage/KMS doubles. It does not establish browser interoperability or actual service deployment. Callback/client configuration, ngrok/proxy/origin/network review, KE provisioner handoff and independent human review remain pending. Existing project databases, credentials and services were not modified. No automatic commit or push was performed.

## Human critical review — pending

| Reviewer | Required review | Result |
| --- | --- | --- |
| Matilde | OIDC/session/key endpoints, configuration and migration compatibility | Pending |
| Alessandra | Public credential binding, canonical bytes, signature verification and browser interoperability | Pending |
| Dani | Atomic audit semantics, failure/concurrency evidence and independent attack scenarios | Pending |
| Chloe | Session/CSRF/error contract and actual browser integration | Pending |
| Benedita/Fabio | Accepted architecture, least-privilege deployment, provisioning gate and report consistency | Pending |

AI read-only reviews and automated tests are not independent human approval. Record actual corrections, accepted/rejected suggestions and evidence after the team reviews this increment.
