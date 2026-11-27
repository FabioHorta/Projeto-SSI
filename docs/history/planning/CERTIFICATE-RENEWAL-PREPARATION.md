# Certificate renewal: isolated preparation

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-26. Fabio approved only generation/validation in a separate folder. No active replacement, trust update, deployment, restart or credential rotation.

Reuse existing MinIO/OpenBao TLS generators with RSA-3072, SHA-256, 90-day expiry, current SANs/purposes and separate CA/server keys. Candidates live under ignored secrets/certificate-candidates/<service>/<random UUID hex>. Existing candidates are never overwritten; incomplete candidates are preserved for review and are not labelled prepared.

Reuse the local public-certificate validator. Additionally check only the staged private keys against staged public certificates. A prepared manifest records service, candidate identity, public fingerprints and validity; revalidation checks it before accepting a candidate. Active private keys are never read. Validity starts at generation, so a practice candidate is not a certificate to activate months later without fresh review.

- [x] Test independent staged paths, key/certificate mismatch, altered manifest/public fingerprint, invalid candidate identity and overwrite refusal.
- [x] Implement generation and offline revalidation; no Docker/network calls or automatic activation.
- [x] Generate/validate one actual candidate per service, confirm active public certificate fingerprints unchanged and record evidence.
- [x] Document commands, key protection, current limits and AI use. No commit/push.

Recorded outcome: both actual candidates prepared/revalidated, active public file checksums unchanged, five focused tests and all 66 infrastructure tests passed. No activation/trust change/restart. AI source review completed; real Windows junction coverage added.
