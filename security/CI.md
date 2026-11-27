# Continuous integration quality and security checks

The workflow is [code-quality.yml](../.github/workflows/code-quality.yml). It runs on pushes, pull requests and manual dispatches once committed and pushed. Creating this file locally does not activate GitHub checks or branch protection.

## Required checks

After the first remote run, configure the ruleset for `main` to require these check names:

| Check | Purpose |
| --- | --- |
| `Source quality` | Python/JavaScript syntax, Ruff/ESLint correctness rules, test prerequisites, crypto contract regressions, Bandit and npm dependency advisories. |
| `Python tests` | Backend and infrastructure tests, dependency consistency and Python dependency advisories. |
| `Secrets and gate tests` | Redacted Git history scanning plus tests of declarations, scanner exceptions and quality gates. |
| `AI usage declaration` | Existing, separate PR contribution declaration; it does not prove authorship or run application tests. |

Require a pull request and human approval as well. Keep force pushes blocked. This implementation does not modify remote rules. Required status checks prevent merging failures only when the repository rules enforce them; they do not prevent local commits or pulls.

## Scope and boundaries

- The new workflow executes proposed code with `contents: read`, no supplied application secrets and no persisted checkout credentials. Official actions are pinned by commit SHA.
- The existing `pull_request_target` declaration workflow remains unchanged and does not check out proposed code. Never add PR code execution to that workflow.
- PostgreSQL runs as a disposable GitHub service. Its database ends in `_test`; the password and JWT value are public synthetic test values, never credentials for the shared demo. No Compose deployment, MinIO/OpenBao connection or local `.env` file is used.
- ESLint dependencies use exact versions and `package-lock.json`; `npm ci --ignore-scripts` avoids package installation scripts. Python tools and direct dependencies are pinned where specified; transitive Python dependencies are resolved on installation, so this is not a complete Python lockfile.
- Gitleaks scans fetched Git history, not ignored local secret directories. Existing path-and-value-scoped synthetic fixture exceptions remain unchanged and have positive/negative tests. It scans committed content after push; retain the local pre-commit hook to catch leaks before publication.
- Bandit currently blocks high-severity, high-confidence findings (`-lll -iii`). npm blocks high/critical advisories; pip-audit blocks reported Python dependency vulnerabilities. Scanner/network failures are failures, not ignored results. These tools cannot prove the absence of vulnerabilities.
- Frontend source requires a nonempty `*.test.js`, `*.test.mjs` or `*.test.cjs` suite executed with Node's native test runner. Use `node:test` and `node:assert/strict`. Browser-specific tests need suitable mocks or a separately agreed browser runner. The source preflight is a prerequisite heuristic, not a test coverage guarantee.
- Crypto probes run only when `frontend/crypto/src` exists. They check approved constants and known Base64url, concatenation, Unicode and canonicalisation regressions. They are not a complete JCS conformance suite or encryption/signature validation. When product JS/crypto is absent, the output explicitly says `NOT APPLICABLE`; gate fixture tests do not count as implemented application crypto tests.

Do not add deployment credentials to this workflow. Keep destructive integration tests against real services in a separately reviewed, opt-in environment. Changes to the workflow, contract probes or exception rules need human review, since contributors can propose changing the checks themselves.

## Local checks

Use a separate Python virtual environment if desired. From the repository root:

```text
python -m pip install -r security/requirements-ci-tools.txt -r requirements-ci.txt
npm ci --ignore-scripts --no-fund --no-audit
python security/check_quality.py
python -m ruff check backend infra security
npm run lint
npm run check:crypto
npm run test:quality
python security/check_quality.py --javascript-tests
python -m bandit -r backend/app infra -lll -iii -q
python -m unittest discover -s infra -p "test_*.py"
python -m unittest discover -s security -p "test_*.py"
python -m pip check
python -m pip_audit --progress-spinner off --strict
npm audit --audit-level=high
```

Run `python -m pytest tests -q` from `backend/`. For the four scanner exception tests, install Gitleaks 8.30.1 on PATH or set `GITLEAKS_TEST_BINARY` to its executable; otherwise those tests skip locally. CI installs it explicitly. If integrated backend DB tests are present, supply an isolated disposable `_test` database rather than demo credentials.

## Evidence: 2026-11-27

Local Windows validation: 103 backend tests and 20 subtests passed, including a fresh isolated dependency installation; 66 infrastructure tests passed; 23 security tests ran (22 passed and one unavailable Windows file-symlink test skipped). All four actual Gitleaks exception tests ran. Six Node gate regression fixtures passed. Syntax, Ruff, ESLint and configured Bandit checks passed. `pip check` passed; pip-audit and npm audit reported no known vulnerabilities at the time of testing. A pre-existing Starlette/httpx deprecation warning remains.

Gitleaks reported no leaks in 30 fetched commits or in a temporary staged copy of Git-selected current/new files. The user's index was not modified. The original `origin/crypto` snapshot was rejected for its 92-byte nonce and its encoding module separately failed syntax validation. No teammate branch was changed.

Main currently contains no product frontend JS or crypto directory, so their application tests/probes report not applicable. The first GitHub run must still verify Linux behavior, installation of the pinned Go scanner and the disposable PostgreSQL service. Docker was not started locally. No commit, push, deployment or remote ruleset change was performed.

References: [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use), [ESLint flat configuration](https://eslint.org/docs/latest/use/configure/configuration-files), [Ruff settings](https://docs.astral.sh/ruff/settings/).
