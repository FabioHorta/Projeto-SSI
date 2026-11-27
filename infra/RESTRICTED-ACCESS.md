# Restricted backend access

Update 2026-11-26: the active MinIO uses [TLS](MINIO-TLS.md). The HTTP-only provision/grants/verify CLI below now refuses that deployment before mutations; its earlier live results remain historical. Use the TLS runtime file and storage check for the current adapter, and coordinate later TLS-aware administrative tooling separately.

Approved parameters: [review document](../docs/history/planning/RESTRICTED-APPLICATION-ACCESS.md).

## Recorded local result (2026-11-25)

Provisioned cloud_app, cloud_app_storage and the private ciphertext bucket. Four offline checks and live verification passed: password login, synthetic table CRUD, append-only audit ACLs, denied SQL administration/DDL, permitted S3 put/get/list/delete, and denied anonymous/cross-bucket/bucket-delete/policy/IAM operations. DeleteBucket denial was checked directly against the server (403), not inferred from mc refusing to remove a nonempty bucket. Synthetic probes were removed.

Actual backend tables are absent in this local database; their permissions and real API integration remain pending migrations. Other PostgreSQL databases retain existing PUBLIC connection grants. No claim of complete cross-database isolation or immutable audit logs is made.

Run from the repository root with Python 3 and Docker running. Build the administrative client from the fixed official source release because the registry/download endpoints were unavailable:

```powershell
docker build -f infra/minio/Dockerfile.client -t perdeu-se-na-cloud/mc:RELEASE.2025-08-13T08-35-41Z infra/minio
python -m unittest discover -s infra -p test_restricted_access.py
python infra/restricted-access.py provision
python infra/restricted-access.py verify
```

`provision` creates ignored `.env.backend` with independent credentials, a non-admin PostgreSQL role, the private `cloud-ciphertext` bucket, and its restricted S3 identity/policy. It refuses to replace existing role/user/policy/bucket names. This is not an all-or-nothing transaction across PostgreSQL and MinIO: after a partial failure inspect which resources exist before retrying; never delete real data or reset passwords automatically.

Only this project's application database loses PUBLIC CONNECT/CREATE/TEMP, and public schema CREATE. Its owner keeps administrative rights. Other databases retain existing PUBLIC grants; runtime credentials are not claimed to be unable to connect to those databases. Authentik runs on a separate cluster and is unchanged.

After Matilde runs the approved Alembic migrations using the migration context:

```powershell
python infra/restricted-access.py grants
python infra/restricted-access.py verify
```

`grants` grants DML only on the explicit application table allowlist; audit_log receives SELECT/INSERT and usage on its serial ID sequence if present. New tables receive nothing automatically. The script never runs migrations or creates substitute application tables. `verify` exercises real password authentication, denied DDL, synthetic CRUD and audit append-only ACLs, and S3 allowed/denied operations. It removes its synthetic tables, object and auxiliary bucket; it does not establish real API integration or tamper-proof logs.

## Backend handover

Keep root `.env` unchanged: Compose still needs its existing administrative values. `.env.backend` is NOT loaded automatically by Matilde's current backend. Load its values into the backend process environment explicitly, without displaying them, or arrange an explicit settings-file option with Matilde. Existing application/session settings still need to be supplied. Do not use `.env.backend` to initialize Compose services. Do not replace config.py/db.py or create a second engine.

MINIO_ACCESS_KEY, MINIO_SECRET_KEY, MINIO_BUCKET and MINIO_ENDPOINT still need integration into the existing Settings class/storage adapter. No fallback to root credentials. Local endpoint addresses are for a backend running on the host; a containerized backend requires reviewed service-hostname settings and network membership.

The MC helper uses project storage network access and root credentials supplied via stdin solely for provisioning; it has no Docker socket mount and is removed after each command. A Docker/host administrator can still inspect credentials. Generated files rely on local account protection; chmod does not configure Windows ACLs fully. Do not share files, paste secrets into chat, or commit them.
