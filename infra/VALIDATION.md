# Infrastructure validation

Latest transport evidence (2026-11-26): see [MinIO native TLS results](MINIO-TLS.md). The original HTTP deployment checks below are historical and do not replace the current TLS verification.

Date: 2026-11-18.

- Docker Desktop started through `docker desktop start`.
- Docker Linux engine responded with version 29.5.2.
- Ports 5432 and 5433 are occupied by existing services; this project uses loopback port 55432 instead. Ports 55432, 9000, and 9001 were free before deployment.
- `docker compose config --quiet` passed.
- Local `.env` generated with independent cryptographically random passwords; `git check-ignore .env` confirmed exclusion.
- MinIO public image retrieval failed from Quay (401) and Docker Hub (repository unavailable/access denied). A local build from official source is being validated instead.

Runtime validation passed:

- PostgreSQL and MinIO reached healthy status.
- PostgreSQL accepted a synthetic record and authenticated S3 upload/download succeeded.
- Both the record and object survived forced recreation of this project's containers with volumes preserved.
- Services publish only loopback ports: PostgreSQL 55432, MinIO 9000/9001.
- The initial S3 test upload failed because the test request lacked the payload hash required for signing stdin data. Adding the SHA-256 header corrected the test; the full check then passed.

Reproduce with `python infra/check-persistence.py`. This verifies local storage operations and persistence, not application-level security. Synthetic test evidence remains in the development volumes.

## Remote access preparation

- Official ngrok image was pinned by digest in `compose.remote.yaml` (removed 2026-11-30; see Git history before `chore/compose-consolidation`).
- Agent version 3.39.13 verified in a temporary container with networking disabled.
- Separate remote Compose configuration passed `config --quiet` with a temporary dummy token. No real account token was provided or recorded.
- No ngrok agent remains running and no public tunnel was started.
- Storage services remained healthy after these checks.
- End-to-end remote access remains untested until an integrated application and ngrok account token are available.
