# Branch integration and documentation organisation

Date: 2026-11-27. Direct AI user: Fabio. Human implementation review: still required; no independent human acceptance is generated here.

## Prompts and scope

Fabio requested: “podes puxar o que ja esta feito para a main sem conflitos?” He then requested removing unnecessary clutter and placing changed architecture/decision documents in a separate reasoning-history folder. When a PR declaration issue arose, he explicitly instructed the assistant to continue the original work.

The assistant explained that it would test merges in an isolated worktree, preserve authorship and existing main modules, exclude known broken crypto code, archive reasoning rather than destroy evidence, and fix moved-document links. No remote push or service deployment was requested.

## Contribution and corrections

Merged Matilde's backend c7aabe7, Benedita's Contract 67562b6 and Chloe's frontend 993afa5 in a local integration branch. The backend/frontend merges had no text conflicts. Four Contract duplicate-file conflicts retained main's current package text, unused-import cleanup and current documentation; the substantive schemas/policies were already present. Crypto 40b8655 was not merged because its syntax/nonce/helper defects and empty tests remain unresolved.

Added three Node/fake-DOM prototype regression tests and a limitations note rather than claiming the UI authenticates or encrypts. Added a Windows platform marker to the pinned uvloop dependency without changing the Linux version. A focused read-only AI review found no blocking source-integration regression; it did not replace real PostgreSQL/runtime validation or human review.

Moved 35 dated/superseded/source documents into appropriate current/history locations, including the accepted baseline in architecture and unfinished custody record in operations. Earlier Word/JPEG artifacts, proposals, plans, reviews and meeting evidence remain available under docs/history. Corrected relative links and added navigation/current integration notes. Deleted only an empty CSS placeholder and its HTML reference, plus Alembic's one-line generic README. No executable backend/UI logic, AI evidence, credentials, live data or certificate material was deleted.

## Evidence and limitations

In the isolated source tree, 114 offline backend tests and 24 subtests passed. Two real-PostgreSQL modules were explicitly excluded locally because Docker was closed; they remain in GitHub CI. All 66 infrastructure tests passed; 23 security tests ran with 22 passing and one unavailable Windows file-symlink privilege skip. Three frontend and six gate fixtures passed. Syntax, Ruff, ESLint, configured Bandit, dependency consistency and Python advisory checks passed at validation time. Markdown links and conflict/whitespace checks were reviewed.

No real .env was read: backend tests used synthetic environment values and the isolated checkout contains no credential files. No shared service start, migration, credential change or public tunnel change occurred. Missing file-router/production-service bindings, real OIDC, trusted keys, browser crypto and durable audit remain explicit dependencies.

The PR-format diagnosis was separate: the supplied declaration passes the existing validator with plain hyphens and fails with literal escaped hyphens. No declaration was altered or transmitted to another member, and no validation rule was relaxed.

A follow-up AI review corrected a documentation misreading: the existing auth body-limit middleware is already scoped to login/register, not a global 16 KiB limit. The current status now correctly requires a separate streaming file-envelope limit. No middleware behavior was changed.

The source integration is intended for a local fast-forward of main after validation; record the actual commit in Git rather than inventing a hash before commit. No remote publication is performed by this operation. Fabio/team must review actual runtime integration and the archived/current distinction.
