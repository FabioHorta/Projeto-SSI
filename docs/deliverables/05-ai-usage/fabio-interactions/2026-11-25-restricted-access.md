# Restricted runtime access implementation

Date: 2026-11-25. Direct AI user: Fabio. Human review of generated implementation: pending.

## Prompt and approved scope

After reviewing a Portuguese summary of the proposed separate PostgreSQL/MinIO credentials and permissions, Fabio instructed: "okay podes". The proposal had explicitly explained the runtime DeleteObject tradeoff and separate administrative credentials.

## AI contribution

Inspected backend settings and table names, and local database metadata. Added infra/restricted-access.py, four offline tests, a fixed-source MinIO client Dockerfile and English operator documentation. Provisioned independent local credentials in ignored .env.backend, the cloud_app PostgreSQL role, cloud_app_storage MinIO identity, its scoped policy and private cloud-ciphertext bucket. Preserved administrative .env values and Matilde's application/configuration files.

The official client registry returned 401 and the historical binary endpoint returned 410. Used official mc source tag RELEASE.2025-08-13T08-35-41Z (commit 7394ce0dd2a80935aded936b09fa12cbb3cb8096) and pinned build/runtime base image digests. No replacement storage product was introduced.

## Verification and corrections

- Initial offline tests failed before the implementation existed, then passed.
- Added a failing regression test proving Windows text pipes changed LF to CRLF. Binary subprocess pipes fixed the credential transport issue.
- Explicit ephemeral mc alias configuration succeeded where credential-URL configuration produced signature errors; secrets travel via stdin and are not printed.
- Four offline tests passed. Live verification passed real password authentication, synthetic CRUD/append and denied SQL administration, schema/table creation, audit UPDATE/DELETE and table ownership operations.
- Live S3 put/get/list/delete passed. Anonymous reads, cross-bucket listing, policy and IAM administration were denied. A direct signed DeleteBucket request returned 403: mc's local nonempty-bucket refusal was insufficient evidence and the test was corrected.
- Synthetic tables, objects and the auxiliary bucket were removed.

## Limitations and human review

The local database has no backend application tables yet. Matilde must run the approved migrations; Fabio then applies explicit grants and the team tests real backend integration. Other PostgreSQL databases retain existing PUBLIC connection grants. This increment does not establish cross-database connection isolation, immutable audit logs, cryptographic deletion or browser authorization. The backend does not automatically read .env.backend and still needs the agreed MinIO settings integration. Review Windows file ACL protection, new-table grants and the documented DeleteObject tradeoff. No credentials appear in this record; no commit/push was performed.
