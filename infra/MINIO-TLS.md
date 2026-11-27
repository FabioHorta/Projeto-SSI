# MinIO native TLS

Owner: Fabio. Activated and tested on Windows Docker Desktop on 2026-11-26. This secures the storage transport; it does not implement file authorization, browser encryption or the persistent file service.

## Configuration and trust

Use the explicit TLS override for every operation that can recreate MinIO:

```powershell
docker compose -f compose.yaml -f compose.storage-tls.yaml up -d --no-deps --no-build --pull never --wait minio
```

The base compose.yaml remains a loopback development HTTP profile. Running its `up` command alone can replace the TLS configuration: it is not an automatic fallback and must not be used to recreate the active TLS deployment. Do not use --remove-orphans: Authentik/OpenBao are other services in the same project. Do not use down -v.

The override preserves the existing named /data volume and loopback API/console port mappings. It mounts secrets/minio/tls read-only at /run/minio-tls and passes --certs-dir to MinIO. The existing server remains UID/GID 10001. The healthcheck uses HTTPS with the explicit public CA.

| Setting | Meaning |
| --- | --- |
| RSA 3072 / SHA-256 | Independent CA and server keys; certificate signing algorithm |
| Validity | 90 days from generation, with a five-minute not-before clock-skew allowance |
| SANs | DNS minio/localhost and IP 127.0.0.1; no wildcard or ngrok identity |
| secrets/minio/operator/ca.key | Signing private key; never mounted in any service |
| secrets/minio/tls/private.key | Server private key; only the MinIO service receives this directory |
| secrets/minio/tls/public.crt | Server certificate |
| secrets/minio/tls/ca.pem | Public CA certificate; clients receive only this file |
| Host endpoint | https://localhost:9000 with the configured MINIO_API_PORT replacing 9000 if changed |
| Container endpoint | https://minio:9000 on the project storage network |

Trust is explicit in each client. No CA was installed in Windows/system/browser trust, no SSL verification was disabled and OpenBao's CA/key were not reused. An ordinary browser may therefore show a trust warning for the local console; the backend uses explicit trust independently.

## Local setup

Install the existing backend storage and local operator dependencies in your environment:

```powershell
python -m pip install -r backend/requirements-storage.txt -r infra/requirements-kms.txt
python infra/minio-tls.py prepare
python infra/minio-tls.py runtime-env
```

Both preparation steps refuse to overwrite existing output. They do not restart services, change passwords or replace .env.backend. The generated host runtime file is secrets/minio/runtime/.env.backend.tls; it copies the restricted runtime settings and adds the HTTPS endpoint and absolute MINIO_CA_BUNDLE path. Do not distribute it: each member generates local credentials/certificates. It is not automatically loaded by Matilde's app.

Windows directories have inheritance removed and access granted to the current operator account. The service key is unencrypted on disk so unattended startup works; its protection relies on ACLs and the read-only, narrowly scoped mount. A host/Docker administrator remains trusted. Actual read access as UID 10001 was checked before activation. On Linux, the TLS directory/key must be provisioned with group 10001 (directory 0750, key 0640); the helper sets this group when run by root. Unprivileged Linux generation may need an explicit operator ownership adjustment before deployment. Linux reproduction has not been verified.

## Backend interface for Matilde

The existing factory gains an optional explicit ca_bundle string:

```python
storage = create_storage(
    endpoint=settings.minio_endpoint,
    access_key=settings.minio_access_key,
    secret_key=settings.minio_secret_key,
    bucket=settings.minio_bucket,
    ca_bundle=settings.minio_ca_bundle,
)
```

These Settings fields are an integration target, not already implemented in Matilde's branch. The container receives only the public CA mounted at its chosen path; the host-generated absolute path is not portable to a container. Missing/invalid CA files fail before SDK client creation. Non-loopback HTTP remains rejected; an explicit CA with HTTP or a boolean disabling verification is rejected. No CA argument preserves normal system certificate verification.

## Validation and legacy tools

```powershell
python backend/scripts/check_storage.py --env-file secrets/minio/runtime/.env.backend.tls
```

This creates only a fresh synthetic object with restricted S3 credentials, verifies exact bytes and conditional duplicate rejection, then deletes that object. It is not browser crypto or API integration.

infra/check-minio-tls.py records an exclusive pre-transition fingerprint with `baseline` and compares it with `verify`, including the named data volume, bucket inventory and unrelated container identities. Its baseline is local ignored evidence under .tools; do not overwrite it to conceal a mismatch. In this deployment the baseline bucket contained zero objects, so matching inventories does not demonstrate preservation of pre-existing nonempty user content. Existing volume identity was preserved.

infra/restricted-access.py and infra/check-persistence.py currently remain HTTP-only and now refuse to run when the active MinIO has TLS, or its transport mode cannot be established. The guard runs before their mutations. The read-only check-environment.py still checks service health/TCP, not TLS semantics. These scripts must not be presented as complete TLS-aware provisioning/persistence tools.

## Recorded results

- 16 storage tests passed, including explicit CA acceptance and unsafe/missing/invalid CA rejection.
- 4 certificate/local HTTPS tests and 2 legacy-mode guard tests passed.
- Real MinIO: trusted HTTPS succeeded; unrelated CA and wrong hostname were rejected; plain HTTP health was not accepted.
- Docker storage-network HTTPS to minio returned 200 using only the public CA.
- Restricted S3 synthetic round trip/duplicate rejection/cleanup passed over TLS.
- Existing /data volume and empty object inventory matched; all other existing service container identities were unchanged.

Certificate renewal is manual and not implemented by prepare. Review renewal before the 90-day expiry; do not weaken verification or delete/replace the CA automatically when it expires. Existing files are deliberately preserved on rerun.

References: [pinned MinIO TLS guide](https://github.com/minio/minio/blob/RELEASE.2025-09-07T16-13-09Z/docs/tls/README.md), [Boto3 certificate verification](https://docs.aws.amazon.com/boto3/latest/reference/core/session.html).
