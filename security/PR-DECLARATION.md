# Required pull request declaration

## Local implementation versus GitHub enforcement

The PR template and `.github/workflows/pr-declaration.yml` are prepared locally. Merge enforcement is NOT active until these files are published to the repository's default branch, the workflow runs successfully, and a repository administrator makes `AI usage declaration` a required check for `main`. No remote settings were changed by this implementation.

## Workflow parameters

| Parameter | Meaning |
| --- | --- |
| `name: PR declaration` | Workflow display name. |
| `pull_request_target` | Uses trusted base-branch workflow code for PR metadata validation, so a proposed PR change cannot replace the validator for its own run. No PR checkout, code execution, secrets, or write token is used. |
| `types` | Runs on creation, body/title edits, new commits, reopening, and marking ready for review. |
| `permissions: {}` | Grants no repository permissions to the workflow token. Validation reads the supplied event file only. |
| `name: AI usage declaration` | Stable check name to select in branch protection. |
| `runs-on: ubuntu-24.04` | GitHub-hosted runner with Python available. |
| `timeout-minutes: 2` | Stops a hung validation rather than running indefinitely. |
| `shell: python` | Runs fixed Python code; the PR text is loaded as JSON data, never interpolated into shell commands or executed. |
| `GITHUB_EVENT_PATH` | GitHub-provided path to the event payload containing the PR description. |

The validator requires exactly one of each declaration field, Yes/No choices, author identification, actual human-review text, and the checked confirmation. Declared direct AI users must be Fábio and/or Benedita. If AI outputs were received, their description is required. Direct AI use or received outputs requires a record path under deliverable 5. Names and record paths are self-declared: the validator does not authenticate authors, verify file existence, judge review quality, or establish that a declaration is true. Human reviewers must inspect the evidence.

## Activation on GitHub — still pending

After explicit publication authorisation and authenticated administrator access:

1. Publish the trusted workflow and template on the default branch.
2. Open a test PR, confirm that an incomplete declaration fails, then complete it and confirm the check passes. Verify that editing it back to an incomplete state fails again.
3. Protect `main`: require pull requests and require the `AI usage declaration` check from GitHub Actions. Apply the rule to administrators as well if the repository plan supports it, and avoid routine bypass permissions. Preserve existing protections when configuring this rule.
4. Verify that a failing check prevents merging and that direct pushes cannot bypass the PR requirement.

Availability depends on repository visibility and the GitHub plan. Until these checks are performed, do not report the declaration as technically mandatory. Require human review before merging, especially after PR-description changes; the declaration check is not a substitute for review. Changes to the workflow/template also need human review before integration.

## Local tests

Run `.venv\Scripts\python.exe security/test_pr_declaration.py` on Windows, or `.venv/bin/python security/test_pr_declaration.py` on Linux/macOS, after installing `security/requirements-dev.txt`. The test reads and executes the actual inline validator using synthetic event files. It does not contact GitHub or execute contributor text.

References: [GitHub workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax), [secure use of pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target), [protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches).
