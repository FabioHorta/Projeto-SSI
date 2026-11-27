# Restricted application credentials: parameter review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Owner: Fabio. Status: parameters approved by Fabio; see infra/RESTRICTED-ACCESS.md for implementation and recorded validation results.

## Purpose and approach

Separate application runtime credentials from infrastructure administration. Keep Matilde's settings class, engine and migrations; do not change root `.env` PostgreSQL values because Compose uses those values to initialize/administer the existing database. Prefer a separate ignored `.env.backend` loaded explicitly by the backend process. Merely creating that file does not make the current backend load it.

The alternative of reusing administrator credentials leaves a compromised backend able to administer infrastructure. Granting all current and future tables automatically is also inappropriate: it could give UPDATE/DELETE on the audit chain. Use explicit table grants, reviewed again when migrations introduce tables.

## PostgreSQL proposal

| Parameter or privilege | Proposed value | Reason |
| --- | --- | --- |
| Runtime role | `cloud_app` LOGIN | Dedicated runtime identity with independently generated password |
| Role attributes | NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS | No database/role administration or RLS bypass |
| Database | Existing `cloud_files` | Preserve the current application database; verify the actual configured name before provisioning |
| Database privileges | CONNECT only; no CREATE/TEMP | Runtime does not create schemas or temporary objects |
| Schema | USAGE on public, no CREATE | Access application objects without owning them |
| `users`, `files`, `file_access`, `shamir_fragments`, `auth_sessions` | SELECT, INSERT, UPDATE, DELETE | Support current persistence operations; owner authorization still belongs to FastAPI |
| `audit_log` | SELECT, INSERT only | Support the provisional writer's previous-hash lookup and event append; no history editing |
| Audit serial sequence | USAGE only, if present | Allocate new audit IDs without sequence reset |
| `alembic_version` and new tables | No runtime grant by default | Migrations use a separate administrative context; new tables need reviewed grants |
| Schema/table ownership | Remains outside runtime | A table owner can alter/drop objects even without explicit grants |

PostgreSQL privileges are additive. Verify PUBLIC and inherited role grants: revoking CREATE/TEMP only from cloud_app does not remove rights inherited through PUBLIC. Before revoking PUBLIC privileges on the application database/schema, inspect current dependencies and limit the change to this project. Do not alter Authentik's database or shared system databases. Public CONNECT on other databases must also be checked before claiming cross-database isolation.

Do not blindly grant on ALL TABLES or configure blanket default DML grants: future audit tables must remain protected. Database restrictions alone are not a tamper-proof audit design; an administrator or compromised append-capable writer remains in the threat model.

## MinIO proposal

| Parameter or privilege | Proposed value | Reason |
| --- | --- | --- |
| Bucket | `cloud-ciphertext`, private | Store encrypted objects, not public downloads |
| Application identity | `cloud_app_storage` | Separate from MINIO_ROOT_USER and administrative access |
| Access/secret values | Independently generated; ignored local file | Never reuse database/Auth­entik secrets or expose them to browser code |
| `s3:ListBucket` | Only arn:aws:s3:::cloud-ciphertext | List object keys for reconciliation; API file lists come from authorized database queries |
| `s3:GetObject`, `s3:PutObject` | Only arn:aws:s3:::cloud-ciphertext/* | Retrieve/store ciphertext |
| `s3:DeleteObject` | Same object scope | Clean up confirmed incomplete uploads; this permission also enables deletion of active ciphertext, so it is an explicit runtime tradeoff |
| Bucket creation/deletion, policy changes, IAM administration, other buckets | No grants | Infrastructure operations stay outside backend runtime |
| Anonymous access | No read/write grant | Requests require authenticated S3 credentials |

Use single PUT uploads within the approved size bound initially; do not add multipart, bucket-admin or wildcard permissions without a demonstrated need. MinIO cannot distinguish cleanup of an incomplete object from removal of an active object using this simple policy. API authorization and upload state checks must enforce that distinction. Physical S3 deletion is not proof of cryptographic deletion.

## Backend handover

- Supply POSTGRES_USER=cloud_app and its password through the backend process environment, preserving server-administration `.env` values. Keep the current get_db dependency/engine.
- Propose MINIO_ACCESS_KEY, MINIO_SECRET_KEY, MINIO_BUCKET and MINIO_ENDPOINT to Matilde for the existing Settings class. These are new settings, not implemented yet. Do not silently fall back to root credentials.
- Do not distribute shared secrets in Git, chat or documentation; each local setup provisions independent values.
- Migrations and integration tests need their own explicitly selected contexts; never run table-creation tests with production-like runtime credentials or on the application database accidentally.

## Checks required before provisioning

Inspect existing roles, table ownership, schemas, PUBLIC grants, migrations and MinIO users/policies using non-secret output. Confirm all expected tables exist or report migrations as a blocker. No password resets, ownership transfers or modification of an existing identity without review.

## Acceptance evidence

Use synthetic resources. Demonstrate permitted app-table CRUD and audit append, denied audit UPDATE/DELETE, denied schema/table creation and role/database creation. Verify runtime is not a table owner and cannot access unapproved databases. Test real password authentication, not only SET ROLE.

For S3, demonstrate allowed put/get/delete in the ciphertext bucket; denied anonymous read, cross-bucket access, bucket deletion/policy changes and IAM administration. Remove only the synthetic test objects. Record permissions actually tested separately from inferred guarantees.

## Sources

- [PostgreSQL GRANT](https://www.postgresql.org/docs/17/sql-grant.html)
- [PostgreSQL default privileges](https://www.postgresql.org/docs/17/sql-alterdefaultprivileges.html)
- [MinIO policy documentation source](https://github.com/minio/docs/blob/main/source/administration/identity-access-management/policy-based-access-control.rst)

This review follows the existing requirement to explain new security parameters before provisioning. Fabio approved implementation after receiving the Portuguese summary. Actual provisioning and test results are recorded separately; this design document alone is not evidence of runtime access.
