# Infra

Owner: Fábio.

Docker Compose, PostgreSQL and MinIO configuration, remote access through ngrok, and setup instructions. Never store secrets or service data in Git.

Status: local Compose configuration prepared; see VALIDATION.md for runtime results.

See [environment assessment](ENVIRONMENT.md) and [proposed Sprint 01](../docs/sprints/SPRINT-01.md).

Integration: [proposed infrastructure contract](../integration/INFRASTRUCTURE-CONTRACT.md).
Remote access: [ngrok preparation and runbook](REMOTE-ACCESS.md).

Independent team testing: [local development quickstart](LOCAL-DEVELOPMENT.md). Every member can run the storage services locally with their own credentials and data.

## Start the local services

Fábio's PC is the shared demo server. Only Fábio needs to run this infrastructure for the shared deployment. Other team members develop their assigned components independently and provide their code for integration on that server. Running another local copy is optional. Once the application, authentication, and remote access are configured, team members can use the shared demo through their browsers. PostgreSQL and MinIO administration endpoints remain local to the server.

Run commands from the repository root with Docker Desktop running Linux containers.

1. Copy `.env.example` to `.env` if it does not exist. Replace both password placeholders with different random passwords. Fábio's local `.env` has already been generated and is ignored by Git.
2. Run `docker compose config --quiet` to validate configuration without printing passwords.
3. Run `docker compose up -d --build --wait` (the initial MinIO source build can take several minutes).
4. Run `docker compose ps` to check service health.

| Service | Host address | Address for a future backend in the Compose network |
| --- | --- | --- |
| PostgreSQL | `127.0.0.1:55432` | `postgres:5432` |
| MinIO S3 API | `http://127.0.0.1:9000` | `http://minio:9000` |
| MinIO console | `http://127.0.0.1:9001` | Not needed by the backend |

Credentials are in the local `.env`. Do not share that file through Git, screenshots, or logs. The configured PostgreSQL user is an infrastructure administrator; a restricted application user and a restricted MinIO identity must be agreed before backend integration. Root storage credentials are for local administration only.

## Stop and restart

- `docker compose stop` stops services while keeping containers and data.
- `docker compose start` starts the existing containers.
- `docker compose down` removes project containers and network, preserving named volumes.
- `docker compose up -d --wait` recreates services with existing data.

Do not add `--volumes` or `-v` to the down command unless intentionally deleting the development data. Volumes are persistent storage, not backups. Changing initialization credentials in `.env` does not reset an existing PostgreSQL database password.

## Security scope and remaining work

Ports bind only to `127.0.0.1`. No tunnel is configured. Local connections currently use HTTP/plain PostgreSQL transport; TLS is not configured. The Compose network is project scoped but is not an egress-blocking network. Files must be encrypted by the agreed application cryptography layer before storage; this setup alone does not implement file encryption, cryptographic deletion, access control, or immutable auditing. Docker administrators can inspect container environment variables, so `.env` is a development convenience, not a production secret manager.

MinIO Community is now source-only and its repository is no longer maintained. The public image pulls failed during setup. This demo builds the fixed official source tag `RELEASE.2025-09-07T16-13-09Z` in `infra/minio/Dockerfile`, then runs it as a non-root user. The team must review this maintenance limitation before selecting a production storage solution. The PostgreSQL and base-image tags receive updates; record image digests when freezing the final demonstration.

References: [PostgreSQL official image](https://hub.docker.com/_/postgres), [MinIO distribution and maintenance notice](https://github.com/minio/minio), [MinIO container conventions](https://github.com/minio/minio/blob/master/docs/docker/README.md).

## Persistence smoke check

For a non-mutating check, run `python infra/check-environment.py` first. See [local development troubleshooting](LOCAL-DEVELOPMENT.md#verify-storage) for its parameters and limits.

With Python 3 available, run `python infra/check-persistence.py` from the repository root. This creates synthetic database/object evidence and recreates only this project's containers without removing volumes. It requires Docker access and briefly interrupts these services. It retains the synthetic evidence for inspection.
