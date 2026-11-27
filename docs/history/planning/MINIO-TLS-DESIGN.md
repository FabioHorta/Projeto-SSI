# MinIO TLS: design for parameter review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-26. Status: exact parameters and brief restart approved by Fabio, then implemented and activated. See infra/MINIO-TLS.md for actual test evidence and limitations. This document records the approved design.

## Goal and approach

Enable authenticated HTTPS between the backend and MinIO without disabling certificate verification or replacing existing data. Native MinIO TLS was selected over an additional TLS proxy to avoid a second service/configuration boundary.

## Proposed parameters

| Parameter | Proposed value and reason |
| --- | --- |
| CA | A separate local MinIO development CA; do not reuse OpenBao's private CA key or alter the system trust store |
| Keys/signature | RSA 3072, SHA-256 certificate signatures; use the existing Python cryptography dependency |
| Validity | 90 days for this demo CA and server certificate; fail on expiry, document manual renewal rather than silently replacing keys |
| Server identities | SAN DNS minio and localhost, IP 127.0.0.1; no wildcard, public ngrok hostname or changing LAN IP |
| Certificate purpose | CA basic constraints/path length 0 and signing usage; server non-CA with serverAuth and matching SANs |
| Secret locations | Ignored secrets/minio/operator for CA private key; secrets/minio/tls for private.key, public.crt and public CA certificate. Restrict local operator ACLs and refuse overwrites |
| Container mounts | MinIO receives its server key/certificate and public CA only, read-only; backend receives public CA only. Never mount CA private key |
| Server command | Explicit --certs-dir with MinIO's required private.key/public.crt names |
| Endpoints | https://minio:9000 internally; https://localhost:<existing configured port> on host; preserve loopback port bindings |
| Adapter | Optional explicit ca_bundle path, validated before client creation; default system verification remains enabled; no boolean verify=False parameter |
| Deployment profile | Separate compose.storage-tls.yaml override, explicitly selected; preserve existing volume and ports. Base HTTP profile remains labeled loopback development only; never silently fall back to it after TLS failure |
| Health and tooling | TLS healthcheck with explicit CA; TLS-aware storage check and separate runtime environment file, without overwriting .env.backend. Existing HTTP-only operator/persistence tools must be updated or explicitly refused under TLS, not reported as passing |

## Existing constraints found

MinIO runs as UID/GID 10001. Host file ACL protection must not make the server key unreadable to that container; verify the actual read-only mount with this identity before rollout. Existing provisioning/persistence scripts contain HTTP endpoints, so simply replacing the main Compose command would break them. The isolated TLS override makes this transition explicit but is not by itself a migration of every existing script.

## Validation and deployment boundary

1. Unit tests for certificate SANs/constraints, overwrite refusal and explicit CA configuration.
2. A local TLS fixture proving certificate verification succeeds with the intended CA and fails with an untrusted CA or wrong hostname.
3. Compose validation without printing resolved administrator environment values.
4. After confirmed activation: recreate only MinIO using the existing data volume, with no volume deletion, bucket reset or credential rotation. Brief storage downtime is expected.
5. Test host/internal-container HTTPS and restricted-credential synthetic S3 round trip with cleanup. Check existing storage resources remain accessible; this is not a full backup or proof of all data integrity.

No backend container, OIDC/provider change, public tunnel switch, sharing/deletion flow or modification of Matilde's modules belongs to this stage. Teammates need only the public CA and agreed configuration interface, never private keys. Matilde integrates the final Settings fields later; browser crypto, audit and the persistent FileService remain separate dependencies.

## Sources and course distinction

- [MinIO upstream TLS configuration](https://github.com/minio/minio/blob/master/docs/tls/README.md)
- [MinIO upstream certificate directory](https://github.com/minio/minio/blob/master/docs/config/README.md)

TLS authenticates the storage endpoint and protects transport. It complements browser file encryption and resource access control; it does not replace either. Product options and numeric parameters are project choices, not assertions that these exact settings appear in the lecture slides.
