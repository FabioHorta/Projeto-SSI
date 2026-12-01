# Perdeu-se na Cloud

Start with the [documentation index](docs/README.md): current reports, decisions, integration status and operational instructions. Earlier proposals and architecture artifacts are in [reasoning history](docs/history/README.md).

Infrastructure operation: [consolidated manual](infra/OPERATIONS.md) for TLS-preserving Compose selection, diagnostics, planned start/stop and maintenance boundaries.

Infrastructure update (2026-11-26): the active MinIO uses [native TLS](infra/MINIO-TLS.md). Its recreation requires the TLS Compose override; base-only setup commands describe the separate HTTP development profile.

Computer Systems Security project — University of Beira Interior, 2026/27.

A cloud file storage system with advanced sharing. Documentation is the main priority; the application will demonstrate the proposed security architecture.

## Team

| Member | Responsibilities |
| --- | --- |
| Benedita | Group representative, architecture, documentation integration, presentation, and AI-assisted product-quality justification |
| Fábio | Infrastructure, PostgreSQL, MinIO, Docker Compose, ngrok, backend integration, and AI-assisted product-quality justification |
| Alessandra | Cryptography, key management, Shamir's Secret Sharing, cryptographic deletion, and attack analysis |
| Matilde | Python/FastAPI backend, authentication, access control, and review |
| Chloe | HTML/CSS/JavaScript frontend, API integration, and review |
| Daniel | Audit logging, security testing, and attack scenarios |

Attackers: Alessandra and Daniel. Reviewers: Matilde and Chloe. Benedita and Fábio lead the AI-assisted product-quality justification.

The original team rule reserved direct AI use for project tasks to Fábio and Benedita. Daniel used OpenAI Codex for documentation drafting, evidence comparison and preparation of his critical analysis. He reported a later interpretation allowing AI assistance for all members. The group has yet to confirm whether that interpretation applied to his contribution. [AI usage and review record](docs/deliverables/05-ai-usage/REPORT.md).

Every pull request must declare actual direct use, received outputs, the interaction record and any human review. The [PR template](.github/pull_request_template.md) and automated check still apply the original restriction.

The [automated declaration check](security/PR-DECLARATION.md) validates the PR declaration format. Required-check enforcement must be verified in the actual GitHub ruleset; the workflow file alone does not prove merge protection.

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
| `security/` | Daniel |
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

The integrated source includes session authentication, browser key-vault registration and unlocking, encrypted owner-only uploads/downloads and signed deletion requests. Sharing supports complete DEK envelopes for direct recipients and Shamir shares with collective opening approvals. Chloe's original in-memory UI remains a separate teaching prototype. Source and automated checks do not establish that the full workflow has passed real-browser end-to-end testing. See [current integration](docs/sprints/CURRENT-INTEGRATION.md) for tests, limitations, excluded crypto work and remaining responsibilities.

## Run your own test environment

Before committing, install the [local secret-scanning hook](security/SECRET-SCANNING.md) in your clone. The hook configuration alone does not activate it automatically.

The [CI quality and security workflow](security/CI.md) adds source checks, tests, dependency audits and secret scanning. After its first GitHub run, configure its checks as required in the `main` ruleset; a workflow file alone does not enforce merge protection.

Every team member can run an independent local copy, without depending on Fábio's PC. Follow [the local development quickstart](infra/LOCAL-DEVELOPMENT.md). It creates separate local credentials and starts PostgreSQL and MinIO through Docker Compose. No ngrok account is required.
