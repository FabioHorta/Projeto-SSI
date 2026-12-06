# Project deliverables — working reports

Project: **Perdeu-se na Cloud**, Computer Systems Security, UBI, 2026/27. Last revision: 2026-12-06.

The five reports are written in English Markdown and are the single source for the PDFs in `docs/latex/out/` (built with `python docs/latex/build.py`, which also refreshes `docs/latex/overleaf.zip`). Human review status is recorded in Deliverable 5, section 6.

| Deliverable | Report | Coordinator / support |
| --- | --- | --- |
| 1. System technical description | [REPORT.md](01-technical-description/REPORT.md) | Benedita / Fábio, Chloe |
| 2. Requirements and threat model | [REPORT.md](02-requirements-threat-model/REPORT.md) | Matilde / Alessandra, Daniel |
| 3. Security mechanisms and protocols | [REPORT.md](03-security-mechanisms/REPORT.md) | Alessandra / Fábio, Matilde, Daniel |
| 4. Validation plan and available evidence | [REPORT.md](04-validation-plan/REPORT.md) | Daniel / Alessandra, Matilde; Fábio supplies infrastructure evidence |
| 5. AI usage and critical analysis | [REPORT.md](05-ai-usage/REPORT.md) | Benedita and Fábio / independent criticism by the other members |

## Reading and source precedence

Read reports 1–4 together: report 1 introduces the running example and abbreviations, report 2 defines FR/SR/AT identifiers, report 3 maps mechanisms (M) and report 4 maps tests (T) and their results. Report 5 records AI assistance and the human review status. Existing architecture contracts/runbooks remain the detailed technical sources; they were not replaced by this consolidation.

The assignment and professor's clarification define outcomes; later accepted sprint decisions supersede old proposals. Known confirmed amendments include minimum-k Shamir access, Authentik as selected OIDC provider, dual external audit checkpoints in Supabase and a separate MinIO Object Lock destination (live integration pending), and `/auth/callback` as the callback path. Source disagreements that remain unresolved are labelled as such.

## Before submission

Done:

- [x] Identity-escrow question decided: no escrow (Deliverable 2, §6; Benedita's confirmation of 2026-12-05 in Deliverable 5, §6).
- [x] Lecture coverage for primitives and protocols stated in Deliverable 3 (items without lecture coverage are justified in its §10/§11).
- [x] Review entries of Benedita, Chloe, Daniel and Matilde recorded in Deliverable 5, §6.

Still open (human input needed):

- Alessandra records her review in Deliverable 5, §6 (pending); Fábio confirms his entry (awaiting confirmation).
- Each coordinator reads the PDF of their report before submission.
- Daniel checks the corrected attribution (Fábio used Codex to write up Daniel's analysis; Daniel did not use AI himself).
- Verify the date of the professor's clarification (recorded as an email of 2026-11-20 from the meeting record).
- Prepare the oral presentation: about 10 minutes, at most 12 slides, including AI disclosure, team roles and critical analysis.
