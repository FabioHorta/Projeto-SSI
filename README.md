# Perdeu-se na Cloud

Start with the [documentation index](docs/README.md): current reports, decisions, integration status and operational instructions. Earlier proposals and architecture artifacts are in [reasoning history](docs/history/README.md).

Infrastructure operation: [consolidated manual](infra/OPERATIONS.md) for TLS-preserving Compose selection, diagnostics, planned start/stop and maintenance boundaries.

Infrastructure update (2026-11-26): the active MinIO uses [native TLS](infra/MINIO-TLS.md). Its recreation requires the TLS Compose override; base-only setup commands describe the separate HTTP development profile.

Computer Systems Security project — University of Beira Interior, 2026/27.

A cloud file storage system with advanced sharing. Documentation is the main priority; the application demonstrates the proposed security architecture.

## For evaluators: quick start

Needs only Docker Desktop (running), Python 3.12+ and the packages in `requirements-ci.txt`. No `.env` from the team is needed: every secret is generated on your machine.

```sh
python -m pip install -r requirements-ci.txt
python demo.py
```

The first run downloads images and takes several minutes. At the end it prints the URL (`https://localhost:18443`), the certificate to trust in a separate browser profile, and two test accounts; their passwords are in `secrets/file-demo/oidc.json`. A pseudonymous account needs a one-time invitation: `python infra/file-demo.py invite`. `python demo.py stop` stops everything; `python demo.py reset` removes it.

**If the application cannot run on your machine**, every scenario is documented with screenshots and logs from real runs: start at the [evidence index](docs/deliverables/04-validation-plan/evidence/README.md) and the [validation plan](docs/deliverables/04-validation-plan/REPORT.md). The complete browser run (`2026-12-01-final-demo`) passes 26/26 steps.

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

The team rule reserved direct AI use for project tasks to Fábio and Benedita. Daniel did not use AI himself: Fábio used OpenAI Codex to write up Daniel's audit and validation analysis from Daniel's decisions, and Daniel confirmed those decisions. [AI usage and review record](docs/deliverables/05-ai-usage/REPORT.md).

Every pull request must declare actual direct use, received outputs, the interaction record and any human review. The [PR template](.github/pull_request_template.md) and automated check still apply the original restriction.

The [automated declaration check](security/PR-DECLARATION.md) validates the PR declaration format. Required-check enforcement must be verified in the actual GitHub ruleset; the workflow file alone does not prove merge protection.

## Technologies

Python/FastAPI backend, HTML/CSS/JavaScript frontend (without React) with browser WebCrypto, PostgreSQL, MinIO, OpenBao (key management), Authentik (OIDC single sign-on) and an nginx TLS ingress, all started with Docker Compose. `python demo.py` runs the complete demo on any machine with Docker; ngrok is optional for remote access.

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
| `frontend/crypto/` | Alessandra |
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

The integrated source includes session authentication, browser key-vault registration and unlocking, encrypted owner-only uploads/downloads and signed deletion requests. Sharing supports complete DEK envelopes for direct recipients and Shamir shares with collective opening approvals. The full browser workflow passed 26/26 steps on 2026-12-01 ([docs/deliverables/04-validation-plan/evidence/2026-12-01-final-demo](docs/deliverables/04-validation-plan/evidence/2026-12-01-final-demo)); remaining limitations are listed in the validation plan. See the [validation plan](docs/deliverables/04-validation-plan/REPORT.md) for tested requirements, evidence and remaining limitations.

## Requirements (development and tests only; not needed for `python demo.py`)

- Docker Desktop (Linux containers) with Compose.
- Python 3.12 and Node.js 24.
- Python packages: `python -m venv .venv` then `.venv/Scripts/pip install -r requirements-ci.txt` (Windows) or `.venv/bin/pip install -r requirements-ci.txt` (Linux/macOS).
- Node packages: `npm ci` in the repository root (lint and crypto gate) and in `frontend/` (tests).
- Configuration: deployment variables (credentials, endpoints, session timeouts) are documented in [.env.example](.env.example). Tunable times and limits are in one file per side: [backend/app/limits.py](backend/app/limits.py) and [frontend/api/settings.js](frontend/api/settings.js); crypto parameters are in [frontend/crypto/src/params.js](frontend/crypto/src/params.js).

## How to run the application

The complete application (browser app, FastAPI backend, PostgreSQL, MinIO, OpenBao, lifecycle workers and TLS ingress) runs as the isolated file demo. Details: [infra/FILE-DEMO.md](infra/FILE-DEMO.md). Or simply `python demo.py`, which performs the steps below.

```sh
python infra/setup-local.py                   # once: local credentials
python infra/setup-auth.py                    # once: Authentik secrets
docker compose --env-file .env --env-file .env.auth --profile auth up -d --wait   # Authentik (SSO login)
python infra/file-demo.py prepare             # once: synthetic secrets and TLS certificates
python infra/file-demo.py up                  # start, unseal OpenBao, migrate the database
python infra/file-demo.py oidc                # once: demo SSO client and synthetic users
python infra/file-demo.py status
```

Open `https://localhost:18443` in a separate browser profile that trusts `secrets/file-demo/tls/ca.pem`. User passwords are in `secrets/file-demo/oidc.json`; a pseudonymous account needs a one-time invitation: `python infra/file-demo.py invite`.

Stop with `python infra/file-demo.py down` (keeps data) or remove everything with `python infra/file-demo.py destroy --yes`.

## How to test

| What | Command | Notes |
| --- | --- | --- |
| Backend unit and API tests | `cd backend && python -m pytest -q` | Database tests need `TEST_DATABASE_URL` pointing to a disposable PostgreSQL (`*_test` database); without it they fail with "Test database unavailable". |
| Frontend and browser crypto | `cd frontend && npm test` | Node test runner, no browser needed. |
| Infrastructure | `python -m unittest discover -s infra -p "test_*.py"` | |
| Security gates | `python -m unittest discover -s security -p "test_*.py"` | |
| Lint and crypto contract | `npm run lint` and `npm run check:crypto` | Run in the repository root. |
| All suites with an evidence report | `python infra/collect-evidence.py` | Writes a dated folder under `docs/deliverables/04-validation-plan/evidence/`. |
| Real-browser flows | `node integration/demo-ui/e2e-complete.cjs <output-dir>` | Needs the running file demo and Playwright in `.tools/browser-tests`; Playwright is needed only for these e2e scripts. |

Test results and evidence for each security requirement are in the [validation plan](docs/deliverables/04-validation-plan/REPORT.md).

## Run your own test environment

Before committing, install the [local secret-scanning hook](security/SECRET-SCANNING.md) in your clone. The hook configuration alone does not activate it automatically.

The [CI quality and security workflow](security/CI.md) adds source checks, tests, dependency audits and secret scanning. After its first GitHub run, configure its checks as required in the `main` ruleset; a workflow file alone does not enforce merge protection.

Every team member can run an independent local copy, without depending on Fábio's PC. Follow [the local development quickstart](infra/LOCAL-DEVELOPMENT.md). It creates separate local credentials and starts PostgreSQL and MinIO through Docker Compose. No ngrok account is required.
