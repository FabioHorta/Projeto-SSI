# MinIO TLS implementation plan

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Approved design: [MINIO-TLS-DESIGN.md](MINIO-TLS-DESIGN.md). Fabio approved the parameters and brief MinIO restart on 2026-11-26. Execute inline; no commits, pushes or other service changes.

- [x] Test and implement explicit ca_bundle support. Reject booleans, invalid CA files and use with HTTP; preserve default verification.
- [x] Test and implement 90-day RSA-3072 certificates, exclusive secret creation, Windows ACL protection and real TLS trust/hostname rejection tests.
- [x] Add TLS Compose override and separate restricted runtime environment. Preserve volume/ports; never mount CA private key. Refuse legacy HTTP operator/persistence tools when active server uses TLS.
- [x] Verify offline tests/configuration, existing data mount and key readability as UID 10001. Record a safe pre-restart baseline.
- [x] Activate only MinIO; verify trusted host/internal HTTPS, restricted synthetic S3 round trip and unchanged data mount. Update runbook, handover and AI record.

Review focus: wrong/missing/expired certificates; overwrite refusal; unchanged data volume; Windows ACL/non-root container compatibility; legacy helpers must fail before mutations.

Progress: approved stage completed on Windows. 41 infrastructure and 16 storage tests passed; real HTTPS, negative trust/hostname checks, internal-network health and restricted S3 checks passed. Other service IDs and the original volume matched. Baseline bucket was empty. Read-only AI source review found no critical/important issues; human review and independent Linux reproduction remain pending. Work stays in the existing approved deployment workspace containing the local modules and credentials. No Git history changes or duplicate deployment.
