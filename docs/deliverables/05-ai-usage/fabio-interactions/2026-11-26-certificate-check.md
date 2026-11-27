# Fabio: local certificate diagnostics

Date: 2026-11-26.

## User prompt and scope

Fabio asked to discuss each independent task calmly before implementation and answered "okay" to starting with local certificate files only. Implemented the described read-only diagnostic; no early-warning threshold was chosen on his behalf.

## AI contribution

Added infra/check-certificates.py, its tests and the runbook. It reads only fixed public certificate/CA paths for MinIO/OpenBao. It checks UTC validity dates, signature/issuer against the local CA, expected service/localhost/IP identities and basic project CA/server-purpose constraints. An optional --warn-days value enables an advisory warning; it has no default threshold or renewal side effect.

## Validation and actual response

Tests first failed because the script did not exist, then seven tests passed after implementation. Cases include expiry/future dates, earliest CA expiry, invalid names/purpose/signature and missing/malformed/oversized/multiple files, plus unchanged public input bytes.

The real local read-only run returned PASS for both services: MinIO certificate/CA expiry 2027-02-24 17:24:49 UTC; OpenBao expiry 2027-02-23 10:40:44 UTC. The displayed whole-day counts were 89 and 88 respectively at execution, not a permanent remaining lifetime. No private key, token or password was read; no service contacted or changed, certificate renewed, trust store modified, schedule installed, or commit/push performed.

## Critical analysis and human review

Local CA matching does not independently establish trust if that CA file itself has been altered. File checks do not prove what certificate a running server presents, a matching private key or revocation status. The tool is not a complete X.509 policy/path validator or a guarantee of overall system security. Numeric alert timing remains a user-selected option.

Fabio approved the local-only scope. This record does not claim an independent human code review. Renewal and credential rotation remain separate discussions; teammate-dependent implementation remains for the sprint.

Runbook: [local certificate checks](../../../../infra/CERTIFICATE-CHECK.md).
