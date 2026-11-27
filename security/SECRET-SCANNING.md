# Local pre-commit secret scanning

Scope: detect suspected credentials in staged Git changes before a commit. This does not test XSS, SQL injection, authorisation, or dependencies. No CI workflow or branch protection is configured by this change.

## Installation on each developer's computer

From the repository root, using Python 3:

```sh
python -m venv .venv
```

Windows:

```powershell
.venv\Scripts\python.exe -m pip install -r security/requirements-dev.txt
.venv\Scripts\python.exe -m pre_commit install --install-hooks
```

Linux/macOS:

```sh
.venv/bin/python -m pip install -r security/requirements-dev.txt
.venv/bin/python -m pre_commit install --install-hooks
```

Use `python3` where needed. Keep the environment available: the Git hook uses it. The hook must be installed separately in every clone. Initial setup downloads the official hook and its Go build environment; later executions reuse the cache. The bootstrap dependencies are not fully locked by this file; `pre-commit` itself is fixed at 4.2.0 and Gitleaks at v8.30.1.

## Approved configuration

`.pre-commit-config.yaml` selects the official Gitleaks repository, revision v8.30.1, hook `gitleaks`, and stage `pre-commit`. No baseline is used. `.gitleaks.toml` keeps the default rules and adds one reviewed exception: exact public fixture values (a UUID and a SHA-256 digest) in `docs/architecture/OWNER-ONLY-CONTRACT.md` only. Path and value must both match, so other values in that file, or the same values elsewhere, are still blocked; `security/test_secret_exceptions.py` verifies this. Add new exceptions the same way, never by path alone.

The selected official hook runs `gitleaks git --pre-commit --redact --staged --verbose`. `git` selects Git analysis; `--pre-commit` selects diff-based pre-commit scanning; `--staged` selects staged changes; `--redact` hides detected values; `--verbose` provides finding details. Its upstream definition sets `pass_filenames: false`, because Gitleaks reads Git changes itself. Detection returns a nonzero status and blocks the commit. Hook execution/configuration errors also block the commit; errors are not a successful security result.

## Workflow and limits

Stage changes normally, then commit. On a finding, inspect the location, remove the credential from staged content, stage the correction, and retry. Never paste detected real values into documentation or logs. `.gitignore` is an additional safeguard, not a replacement for scanning. Files already tracked remain tracked even if later ignored.

Local hooks can be bypassed. Mandatory pull-request checks remain a future, separately approved step. A clean result is not proof that all secrets were detected. The hook scans staged additions/changes, not every existing file or all past history. Existing historical findings require separate review; a disclosed real credential must be revoked/rotated, not merely deleted from a file.

## Verification

Run `security/check-secret-hook.py` with the virtual environment's Python. It creates a temporary Git repository, installs the same hook, and checks clean commits, a deliberately invalid synthetic credential, redaction, corrected content, and configuration failure. It does not commit changes in the project. The temporary repository is removed after testing.

Run a separate history assessment with the same installed Gitleaks binary using `gitleaks git --redact --verbose`; the binary is managed inside pre-commit's cache, not automatically added to PATH. Do not use a broad directory scan over the working tree, since the local ignored `.env` intentionally contains development credentials.

References: [pre-commit](https://pre-commit.com/), [Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/tree/v8.30.1), [official hook definition](https://github.com/gitleaks/gitleaks/blob/v8.30.1/.pre-commit-hooks.yaml).
