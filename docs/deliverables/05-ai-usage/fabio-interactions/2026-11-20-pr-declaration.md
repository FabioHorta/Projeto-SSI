# Fábio — pull request AI declaration

Date: 2026-11-20. AI user: Fábio. Tool: Codex. Model/version: not recorded.

## Implementation context

The human-defined team roles restrict direct AI interaction for project tasks to Fábio and Benedita. Other members may receive and critically review their outputs. Fábio requested a PR declaration after discussing the distinction between a responsibility rule and an unenforceable technical block on personal AI use.

## Human prompt — verbatim

> okay podes fazer

Context: approval to implement the previously illustrated declaration for pull requests. This did not authorise repository publication or new automated enforcement.

## AI response and implementation — summary

Codex added `.github/pull_request_template.md` in English and documented the team rule in the root README. The template records the authors, direct AI use and the people involved, outputs received from the authorised AI users, a link to deliverable 5, and human review/corrections. A checkbox asks the contributor to confirm accuracy and compliance. It also requests a change description and validation results.

The template explicitly states that a declaration is not automated authorship proof or a technical restriction on AI tools. No detector, workflow, branch protection, commit, or push was added by this task. The template becomes available through GitHub's normal PR-template mechanism after it is published in the appropriate repository branch; local creation alone does not change GitHub settings.

## Validation

Reviewed template fields against the agreed examples and checked patch whitespace. No runtime test is required for these Markdown changes. Human review and confirmation that the template appears on GitHub remain pending.

## Human critical review — pending

| Topic | Reviewer | Decision and justification |
| --- | --- | --- |
| Declaration wording and role restriction | Fábio / Benedita | Pending |
| Clarity for other contributors | Team | Pending |

## Follow-up — automated completeness validation

**Human prompt — verbatim**

> sim sff isso tera de ser obrigatorio para sabermos o que cada um fez e como fez

**AI response and implementation — summary**

Codex prepared `.github/workflows/pr-declaration.yml` to reject incomplete declarations and inconsistent direct-AI-user declarations. Added field instructions to the PR template and explained parameters/activation in `security/PR-DECLARATION.md`. The trusted base-branch workflow uses `pull_request_target` with an empty permission set, no checkout, and no contributor code execution. It reads the PR description from the JSON event file. It checks declared names, not actual authorship, and checks record path syntax, not linked-file existence or truthfulness.

**Validation**

Nine local test methods passed against the exact inline validator: valid non-AI contribution, blank/unfilled template, unchecked confirmation, unauthorised declared AI user, missing/present AI record, missing/present received-output description and record, duplicate fields, empty author/review fields, and safe handling of shell-like text. `git diff --check` passed. These are local tests, not evidence of GitHub enforcement.

**Remaining activation**

No commit, push, or GitHub settings change was made. Earlier local-only/publication restrictions remain in effect. The workflow must be published on the default branch and tested on a PR; an authenticated administrator must then require its check and the PR flow for `main`. The declaration is not technically mandatory on GitHub yet. Team review of wording and remote activation remains pending.
