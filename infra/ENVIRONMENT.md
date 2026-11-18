# Local environment assessment

Checked on 2026-11-18. These observations describe the host at the time of inspection, not a tested deployment.

| Item | Observation |
| --- | --- |
| Operating system | Windows 11 Home |
| CPU | Intel Core Ultra 7 155H; 16 cores, 22 logical processors |
| Memory | Approximately 31.4 GiB total, 4.1 GiB available during inspection |
| Free space on C: | Approximately 414 GiB |
| Docker client | 29.5.2 installed |
| Docker Compose | v5.1.4 installed |
| Docker context | `desktop-linux` outside the restricted execution environment |
| Docker engine | Unavailable: Docker Desktop Linux engine pipe not found |
| Docker Desktop processes | No matching Desktop/backend processes found |
| WSL | Ubuntu is the default distribution; default version for new distributions is 1 |
| Port 5432 | Already listening on IPv4 and IPv6 |
| Ports 9000, 9001, 8000, 8080, 4040 | No TCP listeners found during inspection |

## Next checks

Update after setup: Docker Desktop now responds with a Linux engine. Port 5433 became occupied when an existing Docker project resumed; this project uses the checked-free port 55432. PostgreSQL and source-built MinIO are running and passed the checks documented in VALIDATION.md. Initial observations below are retained as the assessment history.

1. Start Docker Desktop and confirm that the Linux engine becomes available using `docker version`.
2. If Docker Desktop reports a WSL issue, inspect `wsl --list --verbose`. The default WSL version does not establish the version of an existing distribution. Do not convert distributions without first reviewing the need and impact.
3. Repeat the memory and port checks before starting services.
4. Keep the existing service on port 5432 intact. Prefer PostgreSQL access inside the Compose network; if host access is needed, propose `127.0.0.1:5433` after checking availability.

## Proposed deployment direction

Use Linux containers, persistent named volumes, and a private Compose network. Publish only the local interfaces needed for development. Agree on backend connection settings with Matilde before implementation. Infrastructure storage must receive encrypted files according to the cryptographic design agreed with Alessandra; deploying MinIO alone does not establish the application's encryption guarantees.

No containers, network changes, credentials, or remote tunnels were created during this assessment.
