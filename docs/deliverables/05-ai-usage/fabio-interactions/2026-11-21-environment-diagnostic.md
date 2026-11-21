# Fábio — read only infrastructure diagnostic

Date: 2026-11-21. AI user: Fábio. Tool: Codex. Model/version: not recorded.

## Implementation context

Fábio requested another useful infrastructure task before team integration. Codex proposed a read-only local diagnostic and explained its commands, timeout, outputs and limits before implementation. No new service installation, container startup or data mutation was authorised by this task.

## Human prompts — verbatim

> ha mais alguma coisa que possa implementar neste momento?

> okay podes fazer

After the concrete proposal and parameter explanation:

> sim

## AI response and implementation — summary

Added `infra/check-environment.py`, requiring only Python's standard library. It reads generated/simple `.env` syntax without printing values, checks required variables, verifies Git ignore rules and tracking status for local credentials/runtime paths, queries the Docker Linux engine, validates Compose quietly, queries container health, and attempts local TCP connections.

`--timeout` defaults to two seconds per TCP connection. Each external command has a separate 15-second limit. PASS/FAIL/WARN results distinguish verified probes, failures and skipped/limited checks. Exit code 1 indicates failures, 0 no failed checks; invalid CLI arguments use code 2. The fixed root Compose file/.env are selected explicitly, removing required-variable and COMPOSE_* shell overrides for consistency. No raw command error output is displayed. Unsupported dotenv interpolation/escape syntax is rejected rather than misinterpreted.

Added troubleshooting instructions and `infra/test_check_environment.py`. No services were started or containers recreated. No commit or push was performed.

## Validation and results

Ten unit tests passed using synthetic files and mocked probes: dotenv/quote handling, duplicate/unsupported input rejection, Compose array/NDJSON parsing, stopped/unhealthy/missing services, command unavailability/timeouts, a healthy synthetic configuration, absent .env, invalid ports, tracked configuration/closed ports, and invalid timeouts. Assertions check that synthetic secret values and raw error output do not enter reported results.

The actual diagnostic was run both inside and outside the restricted execution environment. Both runs returned code 1: required variables, Git exclusions/untracked state and Compose syntax passed, but the Docker Linux engine was unavailable to the probes and all three configured local TCP ports refused/failed connection. Service-health queries were skipped because the engine check failed. These findings were reported, not automatically corrected; they do not by themselves establish the root cause of Docker unavailability.

The diagnostic does not test passwords, authorisation, encryption, storage persistence, or complete repository secret absence. TCP reachability does not identify the service listening. Existing persistence and secret-scanning checks remain separate.

## Human critical review — pending

| Topic | Reviewer | Decision and justification |
| --- | --- | --- |
| Script behaviour, parameters and troubleshooting | Fábio | Proposal approved; post-implementation review pending |
| Reproduction on another computer | Team member to be assigned | Pending |
| Live healthy-stack verification | Fábio | Recheck passed after Fábio opened Docker; human review pending |

## Follow-up verification

**Human prompt — verbatim**

> testa agr o docker estava fechado

Fábio clarified that Docker had been closed and opened it. Codex reran the read-only diagnostic outside the restricted execution environment: exit code 0, no failed checks. Docker Linux engine, Compose syntax, both service health checks, all three local TCP ports, required variables and Git exclusions/tracking checks passed. The scope warning remains: reachability/health do not prove authentication or security, and no persistence/data tests were run. No service or data changes were performed by the diagnostic.
