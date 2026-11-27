# CI quality and security implementation

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-27. Fabio authorized adding the missing pipeline and necessary checks. No push, deployment, paid service, production secret or remote branch-rule change is authorized by this implementation.

## Design

Use a separate push/pull_request/workflow_dispatch workflow, read-only contents permission, SHA-pinned official actions and no persisted checkout credentials. Keep the existing pull_request_target declaration validator unchanged; never execute PR code in that privileged workflow.

Three independently named checks: source quality (Python/JS syntax, lint, nonempty test prerequisites, crypto contract regressions and high-severity static analysis/npm audit), Python tests (existing suites, optional integrated backend dependencies, disposable *_test PostgreSQL and dependency audit), and secrets (redacted Gitleaks history scan plus real negative exception/declaration/CI tests). No project infrastructure or ignored local environment is used.

When JS product source exists, require executable nonempty tests; when absent, report not applicable explicitly. Fixed crypto contract regression probes apply only when those modules exist. Empty feature skeleton tests fail rather than providing a green placeholder. Tests/lint cannot prove cryptographic correctness or XSS/SQL-injection absence.

- [x] Add failing unit/fixture tests for syntax, missing/empty tests, crypto regression checks and workflow security invariants.
- [x] Add tracked-source checker, JS contract checks, pinned ESLint tools/lock and Ruff configuration.
- [x] Add the three-job workflow, pinned tools and disposable test DB configuration; preserve the existing declaration workflow.
- [x] Run local checks/regressions, verify the known crypto branch would fail, and resolve only mechanical lint findings without editing teammates' business logic.
- [x] Document required status-check names, actual test evidence, prerequisites/limitations and AI usage. Do not stage/commit/push automatically.

See [validation evidence and remaining remote checks](../../../security/CI.md). A focused read-only review found a JavaScript URL-string false positive; it was reproduced with a failing test and corrected. Human approval, publication and first GitHub execution remain pending.

Versions were checked against public package registries; official action tag SHAs were resolved directly. Local Docker is currently unavailable and will not be started: the GitHub PostgreSQL service must be verified in its first real workflow run after publication.
