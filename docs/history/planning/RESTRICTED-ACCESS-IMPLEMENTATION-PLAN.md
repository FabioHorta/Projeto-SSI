# Restricted access implementation plan

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Approved design: [restricted application access](RESTRICTED-APPLICATION-ACCESS.md).

- [x] Inspect backend settings/table names and local database metadata without reading user data.
- [x] Write offline checks for exclusive secret creation, explicit bucket policy scope and audit grants; observe failure before implementation and then passing checks.
- [x] Implement infra/restricted-access.py with separate provision/grants/verify commands; no root settings or backend application changes.
- [x] Build the fixed-source MinIO client image and provision the approved local identities/bucket.
- [x] Exercise password authentication, denied administration/DDL, synthetic CRUD and audit permissions, and positive/negative S3 operations.
- [x] Record actual results and unresolved migration/integration requirements.

Results on 2026-11-25: four offline checks passed; live provisioning and verification completed successfully. The application tables do not exist locally, so actual table grants/integration remain pending Matilde's migrations. Other PostgreSQL databases retain existing PUBLIC connection rights; no cross-database connection isolation is claimed. Synthetic probes were removed. Do not treat synthetic audit ACL checks as proof of an immutable production audit chain.

Review: no credential printing or password replacement; missing backend tables are a blocker to real integration, not permission to recreate Matilde's schema; no blanket future-table grants; administrative bucket deletion/policy changes must be denied; cleanup must affect only synthetic probes. Keep existing application data intact. No automatic commit or push.
