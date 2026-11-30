# Project deliverables — working reports

Project: **Perdeu-se na Cloud**, Computer Systems Security, UBI, 2026/27. Consolidation date: 2026-11-27.

These five English Markdown reports assemble existing team decisions and evidence. They are substantive drafts for human review, not approved final submissions. Generating them does not implement missing features or certify test outcomes.

| Deliverable | Report | Coordinator / support |
| --- | --- | --- |
| 1. System technical description | [REPORT.md](01-technical-description/REPORT.md) | Benedita / Fabio, Chloe |
| 2. Requirements and threat model | [REPORT.md](02-requirements-threat-model/REPORT.md) | Matilde / Alessandra, Daniel |
| 3. Security mechanisms and protocols | [REPORT.md](03-security-mechanisms/REPORT.md) | Alessandra / Fabio, Matilde, Daniel |
| 4. Validation plan and available evidence | [REPORT.md](04-validation-plan/REPORT.md) | Daniel / Alessandra, Matilde; Fabio supplies infrastructure evidence |
| 5. AI usage and critical analysis | [REPORT.md](05-ai-usage/REPORT.md) | Benedita and Fabio / independent criticism by the other members |

## Reading and source precedence

Read reports 1–4 together: report 2 defines FR/SR identifiers, report 3 maps controls, and report 4 maps validation scenarios. Report 5 records AI assistance and explicitly pending human review. Existing architecture contracts/runbooks remain the detailed technical sources; they were not replaced by this consolidation.

The assignment and professor's clarification define outcomes; later accepted sprint decisions supersede old proposals. Known confirmed amendments include minimum-k Shamir access, Authentik as selected OIDC provider, Supabase for external audit checkpoints and `/auth/callback` as the callback path. Source disagreements that remain unresolved are labelled as such.

## Before submission

- Each coordinator reads and corrects their report; specialist owners check cross-document consistency and record actual human decisions.
- Resolve pseudonymous challenge-consumption semantics, collective wire details, key lifecycle and practical KMS recovery/deletion assumptions.
- Verify exact course citations and final bibliography. Confirm any later Moodle/professor instruction and the required filenames/format.
- Attach selected sanitised evidence with commit/date/environment. Keep planned tests distinct from executed scenarios and do not add overlapping test counts.
- Add actual reviewer names/dates only after review. Reconcile AI quotations with original conversations and complete independent human critical analysis.
- Export the final reviewed documents to the required submission format, preferably using LaTeX as requested by the assignment, and inspect the PDFs. These Markdown drafts have not been exported.
- Prepare the separate oral presentation: approximately 10 minutes, no more than 12 slides, including AI disclosure, team roles and critical analysis. Its content is not created by these reports.

The demonstration remains supporting evidence. Its incomplete later phases do not remove full-design coverage from the reports, and its component tests do not prove an integrated working system.
