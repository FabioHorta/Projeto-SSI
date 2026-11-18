# Perdeu-se na Cloud

Computer Systems Security project — University of Beira Interior, 2026/27.

A cloud file storage system with advanced sharing. Documentation is the main priority; the application will demonstrate the proposed security architecture.

## Team

| Member | Responsibilities |
| --- | --- |
| Benedita | Group representative, architecture, documentation integration, presentation, and AI |
| Fábio | Infrastructure, PostgreSQL, MinIO, Docker Compose, ngrok, backend integration, and AI |
| Alessandra | Cryptography, key management, Shamir's Secret Sharing, cryptographic deletion, and attack analysis |
| Matilde | Python/FastAPI backend, authentication, access control, and review |
| Chloe | HTML/CSS/JavaScript frontend, API integration, and review |
| Dani | Audit logging, security testing, and attack scenarios |

AI users: Benedita and Fábio. Attackers: Alessandra and Dani. Reviewers: Matilde and Chloe. Roles remain fixed throughout the project.

## Planned technologies

Python/FastAPI, HTML/CSS/JavaScript (without React), PostgreSQL, MinIO, Docker Compose, and ngrok for remote access when needed. The demo will run on Fábio's PC.

## Deliverables

1. Detailed system technical description.
2. Functional and security requirements, threat model, and attack scenarios.
3. Security technologies, controls, and protocols, with justification.
4. Test plan for requirements validation.
5. AI usage records, outputs, and human critical analysis.

## Folder structure

| Folder | Owner |
| --- | --- |
| `docs/architecture/` and `docs/presentation/` | Benedita |
| `infra/` | Fábio |
| `crypto/` | Alessandra |
| `backend/` | Matilde |
| `frontend/` | Chloe |
| `security/` | Dani |
| `integration/` | The whole team |
| `docs/deliverables/` | Owners of the five deliverables |
| `docs/sprints/` | The whole team |

Folders are organised by component to support integration. Each component README identifies its owner.

## Independent work and integration

1. Define tasks and acceptance criteria in the sprint plan.
2. Agree on component interfaces in `integration/`.
3. Work on a task branch, such as `fabio/infrastructure` or `chloe/upload`.
4. Verify the component and document its configuration, dependencies, and results.
5. Review the work together and integrate the components, resolving incompatibilities before updating `main`. Use pull requests once remote hosting is available.

Record AI contributions and the corresponding human review in deliverable 5. Never commit passwords, tokens, private keys, personal files, or real user data. Share configuration examples without secrets and keep local configuration outside Git.

## Current status

PostgreSQL and MinIO infrastructure is implemented and has passed local health and persistence checks. The application is not implemented yet. Sprint dates and task commitments have not been agreed.

## Run your own test environment

Every team member can run an independent local copy, without depending on Fábio's PC. Follow [the local development quickstart](infra/LOCAL-DEVELOPMENT.md). It creates separate local credentials and starts PostgreSQL and MinIO through Docker Compose. No ngrok account is required.
