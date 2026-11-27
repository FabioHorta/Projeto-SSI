# Local public-certificate checks

Owner: Fabio. Date: 2026-11-26. Default: read-only local files. An explicitly approved optional live TLS check is now available.

```powershell
.venv/Scripts/python.exe infra/check-certificates.py
```

Without --live, the command reads exactly the selected service's public certificate and CA certificate: secrets/minio/tls/public.crt and ca.pem, or secrets/openbao/tls/server.pem and ca.pem. It does not enumerate secret directories, read private keys/tokens/passwords, contact a network service, install trust, renew certificates or restart anything.

It checks both validity intervals against the current UTC time, issuer/signature relationships to the configured self-signed local CA, the project's CA/server purpose constraints and exact expected SAN identities (service name, localhost and 127.0.0.1). Reports include server/CA dates and whole days until the earlier expiry. Less than one day can therefore display zero days while the certificate is still valid; consult the exact timestamp.

| Option | Meaning |
| --- | --- |
| --service minio | Inspect only MinIO; all services is the default |
| --service openbao | Inspect only OpenBao |
| --warn-days N | Optional early-warning window in whole days, 1–3650; no warning threshold is selected by default |
| --live | Also verify the real endpoint using temporary isolated Docker probes; Docker and the existing pinned Python image must be available |

For example, --warn-days 14 requests an advisory warning when either certificate will expire within 14 days. This does not schedule or perform a renewal. Exit codes: 0 PASS, 1 any FAIL, 2 WARN without failures. Missing/unreadable/invalid public certificate files produce FAIL, not a guessed success. No raw certificate contents or exception diagnostics are displayed.

## Actual local result on 2026-11-26

- MinIO: PASS; server and CA expire 2027-02-24 at 17:24:49 UTC.
- OpenBao: PASS; server and CA expire 2027-02-23 at 10:40:44 UTC.
- Seven synthetic-certificate tests passed, covering normal validity, optional warnings, CA expiry, expired/future certificates, wrong identities/purpose, unrelated CA, missing/malformed/oversized/multiple certificate inputs and unchanged input bytes.

Local-only mode checks files against the local CA file, not an independently pinned trust anchor. It does not prove that the live server presents them, that private keys match, or that certificates have not been revoked. It is not a full general-purpose X.509 path/algorithm-policy validator. Renewal, rotation and scheduled monitoring remain separate topics; none is activated here.

Renewal preparation update: [isolated candidate generation and validation](CERTIFICATE-RENEWAL.md) is now available. No candidate has been activated and this checker continues to inspect the active paths.

## Optional live TLS verification

```powershell
.venv/Scripts/python.exe infra/check-certificates.py --live
.venv/Scripts/python.exe infra/check-certificates.py --service openbao --live
```

Local certificate checks run first. A local FAIL skips that service's live probe and the command fails. Otherwise a temporary container performs a verified TLS handshake with minio:9000 on perdeu-se-na-cloud_storage, or openbao:8200 on perdeu-se-na-cloud_kms. No ports are published and OpenBao stays internal.

The worker validates the CA and expected server name, then compares the peer's DER-certificate SHA-256 to the selected local certificate. This compares certificate identity, independent of PEM whitespace/line endings. It sends no HTTP or application request and uses no credentials. Sealed/uninitialized application state is not tested: valid TLS does not prove service readiness, authorization or upload functionality.

The pinned Python image is reused with --pull never; no registry download/build is performed. The container is UID/GID 65532, read-only, with all capabilities dropped, no-new-privileges, 16 PIDs and 64 MiB memory. Its only mounts are the public CA file and diagnostic worker script, both read-only. It receives host/port/expected fingerprint through bounded stdin, never a token or private key.

The socket/TLS deadline is five seconds. DNS resolution/address fallback can be subject to OS behavior, so the Docker start/attach subprocess has an additional fifteen-second watchdog. Creation and removal each have a ten-second bound. No automatic retry or service restart is attempted.

Only the probe container is removed. Normal cleanup uses the exact container ID returned by Docker. If creation acknowledgement is lost, a random probe name plus matching ownership label must be verified before removal. PASS requires a recognized successful worker result, matching exit code and confirmed removal. Cleanup uncertainty produces CLEANUP_UNCONFIRMED and command failure. A very late Docker create after the cleanup inspection can still leave a stopped probe; no automatic background reaper is installed. Inspect only labelled cloud-cert-check-* containers when resolving this result, and confirm ownership before manual removal; never use broad container cleanup.

Other safe outcomes distinguish TLS_FAILED, CERTIFICATE_MISMATCH, TIMEOUT, CONNECTION_FAILED, input/CA problems and container failures. Raw Docker/TLS diagnostics are not printed. Live failure causes exit 1; optional expiry-only WARN still uses exit 2 if live checks pass.

## Recorded live result on 2026-11-26

- MinIO: local PASS and live TLS PASS; the endpoint presented the same certificate as the local file.
- OpenBao: local PASS and live TLS PASS; the endpoint presented the same certificate as the local file.
- Both probe removals were confirmed. No application request, credential/private-key read, infrastructure port publication or service restart was performed.
- Six synthetic TLS tests, four orchestration tests and seven local certificate tests passed. The complete infrastructure suite passed all 61 tests.
- A read-only AI source review found no important fail-open issue; it did not independently access Docker/network or execute the deployment. Real application readiness and revocation remain outside this diagnostic.
