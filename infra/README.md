# Infrastructure

Owner: Fabio. Start with the [operations manual](OPERATIONS.md): current Compose selection, diagnostics, planned start/stop, troubleshooting and administrative boundaries. It distinguishes deployed infrastructure from prepared and team-dependent work.

The main stack is one `compose.yaml` started with `python infra/stack.py up`; MinIO serves TLS whenever certificates exist. The isolated demos live in `deploy/`. Backend deployment and real OIDC/file integration remain pending.

| Topic | Guide |
| --- | --- |
| Routine operation | [OPERATIONS.md](OPERATIONS.md) |
| Storage TLS | [MINIO-TLS.md](MINIO-TLS.md) |
| Local/live certificate diagnostics | [CERTIFICATE-CHECK.md](CERTIFICATE-CHECK.md) |
| Renewal candidates, not activated | [CERTIFICATE-RENEWAL.md](CERTIFICATE-RENEWAL.md) |
| SecretID rotation procedure/simulated tests | [SECRETID-ROTATION.md](SECRETID-ROTATION.md) |
| OpenBao deployment and recovery | [OPENBAO.md](OPENBAO.md), [OPENBAO-RECOVERY.md](OPENBAO-RECOVERY.md) |
| Identity provider | [AUTHENTIK.md](AUTHENTIK.md) |
| Isolated file demonstration | [FILE-DEMO.md](FILE-DEMO.md) |
| Restricted identities and previous evidence | [RESTRICTED-ACCESS.md](RESTRICTED-ACCESS.md) |
| Independent initial setup/history | [LOCAL-DEVELOPMENT.md](LOCAL-DEVELOPMENT.md), [VALIDATION.md](VALIDATION.md) |
| Backend container/upload interfaces | [CONTAINER.md](../backend/CONTAINER.md), [UPLOAD-RECOVERY.md](../backend/UPLOAD-RECOVERY.md) |

Each member generates local credentials/certificates when reproducing setup; do not share Fabio's environment or secret files. Documentation is the assignment priority. Remaining team implementation/review belongs in the [sprint objectives](../docs/history/planning/OBJECTIVES-BY-NEXT-SPRINT.md).
