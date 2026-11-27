# Fabio: backend container preparation

Date: 2026-11-26.

## User approval

Fabio replied "certo" to preparing the proposed Docker/Compose files and tests without starting the backend or altering Matilde's modules. Design: [BACKEND-CONTAINER-DESIGN.md](../../../history/planning/BACKEND-CONTAINER-DESIGN.md).

## AI contribution

Prepared a digest-pinned Dockerfile, Python-source-only build context, opt-in local Compose profile and prerequisite guard. The profile applies the approved non-root identity, read-only root, limited tmpfs/resources, internal endpoints and four individual read-only runtime/public-CA mounts. It has no root/provisioner/recovery material, repository-root build copy, migrations or alternate Settings/app/engine.

The guard rejects incomplete source, duplicate/unknown/missing runtime fields, placeholders, unsafe endpoints or identities, invalid CA files and non-runtime AppRole metadata. It verifies the existing Settings consumes the agreed configuration before launching Uvicorn. This does not establish actual adapter binding, authenticated KMS login or secure API readiness.

## Evidence

- Guard tests first failed because the guard did not exist, then passed after implementation.
- Five guard tests and three offline deployment-boundary tests passed.
- Combined Compose configuration resolved using .env.example placeholders only, with localhost publication and individual read-only mounts confirmed.
- Running the source prerequisite command against this workspace refused startup, as expected: Matilde's main/config/db/models/requirements are not integrated.
- A focused read-only AI review found no critical/important issues. It could not independently run tests because its Python execution environment failed, and did not access secrets or Docker.

## Boundaries and human review

No image build, backend start, credential generation, real credential read, migration, public tunnel change, commit/push or changes to Matilde's shared modules occurred. Work remains local/uncommitted.

Actual image dependency installation, certificate/secret readability by UID 10001, connectivity and resource capacity remain untested until the integrated source is available and activation is approved. Redaction controls guard/config-import errors; the complete application/Uvicorn import/lifespan/error logs require later secret-safety review. Secure-cookie behavior on HTTP localhost is also not established.

Fabio approved the preparation parameters. This is not an independent human code review. Matilde still needs the Settings/router/model/authentication integrations; Alessandra crypto, Dani audit, Benedita policy review and Chloe UI/API integration remain separate inputs.

Runbook: [backend/CONTAINER.md](../../../../backend/CONTAINER.md).
