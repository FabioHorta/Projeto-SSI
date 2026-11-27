# Fabio: isolated TLS renewal preparation

Date: 2026-11-26.

## User approval

Fabio replied "okay" to preparing new certificates in a separate folder without replacing active files or restarting services. The preceding explanation distinguished server renewal from CA replacement because both existing CAs expire with their server certificates.

## AI contribution

Added infra/prepare-certificate-renewal.py and its tests. Reused existing RSA-3072/SHA-256/90-day MinIO/OpenBao generators and the local public-certificate checker. New material lives only under protected ignored secrets/certificate-candidates/<service>/<random identity>. Only staged private keys are read to confirm matching new public keys; no active private key is needed.

A prepared-not-active manifest records public certificate fingerprints, identity and expiry after validation. Revalidation checks the manifest and the staged material. Existing candidate files are never overwritten/deleted; partial failures remain for review. CLI staging is fixed to the intended directory and rejects stable junction/symlink redirects.

## Validation and corrections

Tests initially failed because the implementation was absent, then passed after implementation. All 66 infrastructure tests passed. Five focused tests cover independent service candidates, matching keys, repeated identity refusal, invalid candidate paths, altered manifest/key mismatch, incomplete material and actual synthetic Windows junction rejection. Junction cleanup removes only the test junction, not its target.

Actual MinIO candidate f3fa2c137e3949359e05ec3200879f3f and OpenBao candidate 02f75e6487244a9f81c2fcf98e328740 were generated and separately revalidated. All four active public certificate files had unchanged pre/post SHA-256 checksums. No service, trust store, client configuration or active certificate was changed; no Docker/network call or active-private-key read was required.

## Critical analysis and review

Candidates start their 90-day validity at generation and are not automatically suitable for a future activation date. CA/server rotation, dual-trust rollout, live acceptance and rollback are not implemented here. No file encryption key or OpenBao recovery/AppRole material was rotated.

A focused read-only AI review found no blocking normal-flow defect. It highlighted path checks' trusted-operator assumption and missing link coverage; Windows junction tests were added. Resolve-then-open is not protection against concurrent malicious same-user path swaps or hard links. The unsigned manifest is not independent authenticity evidence against someone who can rewrite the staging material. The reviewer did not access secrets or execute the real generation.

Fabio approved preparation only; independent human review and activation approval remain pending. No commit/push, restart, active replacement or client trust change occurred.

Runbook: [candidate preparation](../../../../infra/CERTIFICATE-RENEWAL.md).
