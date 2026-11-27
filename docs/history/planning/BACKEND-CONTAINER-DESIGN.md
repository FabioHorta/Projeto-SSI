# Backend container: proposal for Fabio's review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-26. Status: preparation approved and delivered; no image built, backend started, credentials generated or shared modules modified. Actual results and limitations are recorded in backend/CONTAINER.md.

## Intent and current blocker

Package Matilde's existing FastAPI application with Fabio's storage/KMS/file interfaces. Keep one app, one Settings class and one database engine. The local workspace does not contain Matilde's main.py, config.py, db.py, models.py or requirements.txt; they exist in remote backend e3a9076. Do not silently replace these files or describe the owner-only flow as integrated.

## Approaches

1. Recommended: prepare a backend Dockerfile, explicit Compose profile, narrow build context/exclusions and startup prerequisite checks now. Require the reviewed combined backend source before building/starting the actual service. This keeps ownership intact and makes missing inputs explicit.
2. Assemble a temporary build tree from the remote backend plus local modules. This permits testing the provisional foundation earlier, but adds a second source assembly/provenance mechanism and risks confusion with the final integrated code. Not selected by default.

## Proposed parameters

| Setting | Proposed value and reason |
| --- | --- |
| Base | Existing project Python 3.12-slim digest 191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b, avoiding a floating image tag |
| Source | backend/ as the narrow build context; explicit exclusions for secrets, environments, virtualenvs, caches and local credentials; no repository-root COPY |
| Dependencies | Matilde's pinned requirements plus reviewed storage dependencies; no replacement dependency list |
| User | UID/GID 10001; application files not writable by the service |
| Process | Uvicorn app.main:app, one worker, no reload; proxy-header interpretation disabled for this local-only stage |
| Listener | 0.0.0.0:8000 inside the container, published only as 127.0.0.1:8000 |
| Limits | Four concurrent requests, 512 MiB memory, 128 PIDs, one CPU; bound resource use during demo. These require measurement, not a claim that all workloads fit |
| Filesystem | Read-only root, writable noexec/nosuid /tmp tmpfs limited to 64 MiB; drop all capabilities and no-new-privileges |
| Networks | Existing project storage and internal kms networks only; no Docker socket or host network |
| Storage | https://minio:9000; public MinIO CA mounted separately read-only, not the server certificate directory/private key |
| KMS | https://openbao:8200; public KMS CA and runtime AppRole profile only, read-only; no provisioner, operator, recovery or root credentials |
| Database | Existing restricted cloud_app identity with postgres:5432; never Compose administrator credentials |
| Runtime configuration | Separately protected container environment with explicit fields; host localhost/CA paths are not copied unchanged. Matilde integrates fields in the existing Settings class |
| Startup | Refuse missing app/source/runtime settings/certificates. Do not run migrations automatically or generate development sessions |
| Health | Local HTTP liveness check against the existing app root; explicitly not proof of database/KMS/storage readiness |

## Scope and acceptance

The next authorized implementation would prepare configuration, guards, tests and handover documents. It would not publish the backend, switch ngrok, edit Matilde's shared modules, run migrations or claim completed uploads. Build/start remain blocked until the combined source and Settings bindings are supplied/reviewed. Image/dependency availability and resource limits must be validated when an actual build becomes possible.

## Team inputs

- Matilde: integrate shared source and dependencies, Settings fields/runtime factory wiring, router factory registration, OIDC and reviewed migrations. Password/JWT routes remain provisional and are not approved for public exposure.
- Fabio: image/profile, safe startup/build checks and infrastructure endpoint/CA/credential handover; later concrete file service/reconciliation.
- Alessandra: real verification helpers/trusted-key inputs; Dani: durable audit interface; Benedita: contract/policy review; Chloe: real session/CSRF API integration. Their missing pieces do not block writing a Dockerfile, but block claiming a completed secure file demo.

TLS for MinIO is complete; this proposal does not weaken it. A public ngrok/proxy stage needs its own origin, proxy trust, OIDC and cookie review before activation.
