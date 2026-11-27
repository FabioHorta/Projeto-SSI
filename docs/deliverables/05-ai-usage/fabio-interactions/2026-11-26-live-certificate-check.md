# Fabio: real TLS certificate diagnostic

Date: 2026-11-26.

## User approval

Fabio replied "sim" to checking the real service certificate: trusted CA, expected hostname, equality to the local certificate and bounded connection time. The explanation specified read-only application behavior, internal Docker access for OpenBao and no tokens, renewal or restart.

## AI contribution

Added --live to the existing certificate checker; default local mode remains network-free. Added a dependency-free Python TLS worker and a bounded Docker driver. The worker performs only the TLS handshake, verifies CA/hostname and compares the received DER SHA-256 fingerprint. It sends no HTTP/application request.

Temporary probes use the existing pinned Python image without pulls, non-root/read-only/capability restrictions and individual public-CA/script mounts. Exact-ID removal is required; uncertain creation requires matching random-name ownership label before cleanup. A successful worker cannot yield PASS if cleanup is unconfirmed.

## Tests and corrections

Tests initially failed because the modules were absent. Synthetic TLS fixtures needed correction: localhost address selection consumed the short timeout on Windows, and identical CA/leaf subject names caused a self-signed-chain rejection. Fixtures now use an explicit matching IPv4 listener and distinct subjects. Production CA/hostname verification was not weakened. Unreachable endpoints may produce either refusal or timeout depending on OS behavior; both are failures.

Six real synthetic-handshake cases, four Docker-driver tests and seven existing local-certificate tests passed. Cases include trusted matching certificate, different fingerprint, independently wrong hostname/unrelated CA, timeout/unreachable endpoint, unknown creation, ownership mismatch, malformed worker output/exit code and cleanup failure. The full infrastructure suite passed 61 tests.

## Actual run

On 2026-11-26, both MinIO and OpenBao returned local PASS and live TLS PASS with confirmed probe removal. No credentials/private keys were read, no application request sent, no service restarted, and no ports published. No image build/pull, commit/push or teammate-dependent integration was performed.

## Critical analysis and review

Five seconds bounds socket/TLS work where the OS honors timeouts; a fifteen-second Docker watchdog additionally bounds DNS/start/attach stalls, with bounded creation/cleanup operations. A late Docker creation can outlive an uncertain cleanup inspection; this is reported as CLEANUP_UNCONFIRMED, never PASS, and may require manual ownership-checked removal. No background monitoring/reaper was installed.

TLS success does not prove application readiness, OpenBao unseal status, revocation status or independent trust if local CA files are altered. It does show that the endpoint completed an authenticated handshake and presented the expected certificate at the time of testing.

A focused read-only AI review found no important correctness/fail-open defect and identified the late-create residual limitation. It did not independently run Docker/network checks and is not a human review. Fabio approved scope; independent human review is not claimed.

Runbook: [certificate checks](../../../../infra/CERTIFICATE-CHECK.md).
