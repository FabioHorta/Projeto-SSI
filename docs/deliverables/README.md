# Project deliverables — working reports

Project: **Perdeu-se na Cloud**, Computer Systems Security, UBI, 2026/27. Last revision: 2026-12-04.

The five reports are written in English Markdown and are the single source for the PDFs in `docs/latex/out/` (built with `python docs/latex/build.py`, which also refreshes `docs/latex/overleaf.zip`). Final human review by each coordinator is still required before submission.

| Deliverable | Report | Coordinator / support |
| --- | --- | --- |
| 1. System technical description | [REPORT.md](01-technical-description/REPORT.md) | Benedita / Fábio, Chloe |
| 2. Requirements and threat model | [REPORT.md](02-requirements-threat-model/REPORT.md) | Matilde / Alessandra, Daniel |
| 3. Security mechanisms and protocols | [REPORT.md](03-security-mechanisms/REPORT.md) | Alessandra / Fábio, Matilde, Daniel |
| 4. Validation plan and available evidence | [REPORT.md](04-validation-plan/REPORT.md) | Daniel / Alessandra, Matilde; Fábio supplies infrastructure evidence |
| 5. AI usage and critical analysis | [REPORT.md](05-ai-usage/REPORT.md) | Benedita and Fábio / independent criticism by the other members |

## Reading and source precedence

Read reports 1–4 together: report 1 introduces the running example and abbreviations, report 2 defines FR/SR/AT identifiers, report 3 maps mechanisms (M) and report 4 maps tests (T) and their results. Report 5 records AI assistance and explicitly pending human review. Existing architecture contracts/runbooks remain the detailed technical sources; they were not replaced by this consolidation.

The assignment and professor's clarification define outcomes; later accepted sprint decisions supersede old proposals. Known confirmed amendments include minimum-k Shamir access, Authentik as selected OIDC provider, Supabase for external audit checkpoints and `/auth/callback` as the callback path. Source disagreements that remain unresolved are labelled as such.

## Before submission

- Each coordinator reads the PDF of their report and records their review in Deliverable 5, section 6 (Alessandra and Matilde are still pending; Fábio's entry awaits confirmation).
- Daniel checks the corrected attribution of the Codex-written text in his sections.
- Decide the identity-escrow question (Deliverable 2, §6) and verify the date of the professor's clarification.
- Add the lecture references for AES-GCM, PBKDF2 and TLS (Deliverable 3, §10).
- Prepare the oral presentation: about 10 minutes, at most 12 slides, including AI disclosure, team roles and critical analysis.
