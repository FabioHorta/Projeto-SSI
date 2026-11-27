# Sprint 01 — Local infrastructure readiness

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Status: proposed; dates and commitments to be agreed by the team.

Owner: Fábio. Integration partners: Matilde and Alessandra.

## Goal

Prepare a reproducible local PostgreSQL and MinIO environment that the backend team can use, with documented configuration and verified persistence.

## Tasks

| ID | Task | Owner | Dependencies | Acceptance criteria | Status |
| --- | --- | --- | --- | --- | --- |
| INF-01 | Inspect the development host | Fábio | None | Record Docker, resources, and port observations | Done; see `../../infra/ENVIRONMENT.md` |
| INF-02 | Make the Docker Linux engine available | Fábio | Docker Desktop | `docker version` reports both client and server | Done |
| INF-03 | Agree on infrastructure interfaces | Fábio with Matilde and Alessandra | Team review | Document database/storage settings, ciphertext ownership, and handling of credentials | Pending |
| INF-04 | Prepare Compose and configuration example | Fábio | INF-02, INF-03 | PostgreSQL and MinIO definitions, persistent volumes, health checks, and `.env.example`; no real secrets tracked | Implemented; interface review pending |
| INF-05 | Validate local infrastructure | Fábio | INF-04 | Both services healthy; database record and test object survive a normal container recreation without volume deletion | Done; see infra/VALIDATION.md |
| INF-06 | Document setup and security decisions | Fábio | INF-04, INF-05 | Another team member can follow start/stop instructions; network exposure and persistence choices explained | Documented; independent walkthrough pending |
| INF-07 | Record AI usage and human review | Fábio | Throughout the sprint | Record prompts/results, human corrections, and reviewer feedback in deliverable 5 | Initial record created; human review pending |

## Integration

- Backend: agree on environment variable names, service DNS names, database ownership/migrations, storage bucket operations, and error handling.
- Cryptography: agree on which component encrypts files and how keys are kept separate from stored ciphertext.
- Security: ask Dani to review service exposure and the scope of audit events.
- Remote access: defer ngrok configuration until the local application and its authentication can be validated.

## Evidence required

- Compose configuration validation, excluding resolved secrets from saved output.
- Service health and backend connectivity results.
- Database and object persistence results after recreation without removing volumes.
- Confirmation that local secrets and runtime data remain ignored by Git.

## Review and retrospective

- Completed work: host assessment, Docker startup, Compose deployment, service health, storage persistence checks, and remote access preparation.
- Current blockers: remote access requires the integrated application and a local ngrok authtoken. Existing PostgreSQL port conflicts were avoided using 55432.
- Decisions pending: team approval of component interfaces, restricted application credentials, and the MinIO maintenance tradeoff.
- Sprint dates: to be agreed by the team.
