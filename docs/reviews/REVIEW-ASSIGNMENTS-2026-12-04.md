# Final review of the reports — who reviews what

Date: 2026-12-04. The five reports were revised (structure, layout, running example, figures, abbreviations, conclusions and references). Each person now reviews **their own parts**, corrects anything wrong and adds what is missing.

**How to review**

1. Read the PDF of your report in `docs/latex/out/` (layout) and edit the Markdown in `docs/deliverables/*/REPORT.md` (content). Never edit the `.tex` files: they are generated.
2. Rebuild with `python docs/latex/build.py` (needs Docker) or ask Fábio to rebuild.
3. When you finish, add or update **your row in Deliverable 5, §6 (Human review register)**: what you accepted, corrected or rejected, and the date. Do not mark a review as done before you have read the text.

---

## Benedita — Deliverable 1 (coordinator) and architecture

| Where | Check | Add if missing |
| --- | --- | --- |
| D1 §1–§3 (context, requirements R-A to R-E, DEC-01 to DEC-07) | Decisions match the team's final choices | Anything decided after 27/11 that is not there |
| D1 §1.2 Running example (new) | The scenario (Fábio, Benedita, the source, `classified-report.txt`, 3-of-3 annex) is correct and convincing | — |
| D1 §5–§6 (architecture, trust boundaries) and the diagrams | Diagrams and captions are correct | — |
| D1 §10 Implementation status and §11 Conclusion (new) | Status of each area is accurate | — |
| D2 §3.1 Coverage | Every assignment requirement is covered | — |
| D2 §6 Identity escrow | **Team decision still open**: keep persistent pseudonymity only, or add threshold identity escrow | Write the decision |
| List of Abbreviations (same in all reports) | Terms and definitions | Missing terms |

## Matilde — Deliverable 2 (coordinator), authentication and API

| Where | Check | Add if missing |
| --- | --- | --- |
| D2 §2 Functional requirements | Statements and "Implementation status" column | — |
| D2 §3 Security requirements | The **short names** and **statements** of SR-01 to SR-25 (now a summary table plus one card each) | SR-20 wording that you have not yet confirmed |
| D2 §4 Adversaries table (new) and §5.0 threats in the running example (new) | Realistic and complete | — |
| D1 §7.1, §7.5, §8 (OIDC, pseudonymous login, API routes table) | Routes, session values (15 min / 8 h / 5 min), challenge rule (consumed by first valid proof or after 5 invalid) | — |
| D3 §7 Identity mechanisms | Matches the backend code | **MFA policy** from the real Authentik configuration (AT-17) |
| D4 T11, T12, T27 and SR-19, SR-21, SR-22, SR-25 (Appendix A) | Results and evidence | — |
| D5 §6 | **Your row is still "Pending"** | Your review |

## Alessandra — Deliverable 3 (coordinator) and cryptography

| Where | Check | Add if missing |
| --- | --- | --- |
| D3 §1.1 Cryptographic parameters (new table) | Every algorithm, size and library is right | — |
| D3 §2–§6 (AES-GCM, signatures, RSA-OAEP, vault, Shamir, KE) | Correct and consistent with your code | Test vectors for the Shamir adapter, if you have them |
| D3 §5 collective opening diagram (new) | Matches the real protocol | — |
| D3 §10 Course alignment | — | **Lecture references for AES-GCM, PBKDF2 and TLS** (only you have the PDFs with pages) |
| D3 §6 "Read path" | — | **Your confirmation** of the metadata/content route split (Daniel accepted; yours is pending, see D5 §5.1) |
| D4 T01–T03, T05, T06, T24 and SR-02, SR-04, SR-15, SR-20 | Results and evidence | — |
| D5 §6 | **Your row is still "Pending"** | Your review |

## Daniel — Deliverable 4 (coordinator), threats and audit

| Where | Check | Add if missing |
| --- | --- | --- |
| D4 whole report | New structure: per-test status table, examples with figures, conclusion with priorities, Appendices A–C | — |
| D2 §5 STRIDE summary, AT-17 to AT-19 and the two new attack trees (deletion, impersonation) | These were added; review them as the threat owner | Threats still missing |
| D1 §7.7 and D3 §8 (audit, now split into subsections) | Content unchanged, only reorganised | — |
| **AI attribution in your sections** | Your sections and the two records in `05-ai-usage/` now say **you did not use AI** and that Fábio used Codex to write up your analysis. **Confirm this is correct.** | — |
| D5 §5.3 and §6 | Your decisions are described correctly | — |

## Chloe — browser and user interface

| Where | Check | Add if missing |
| --- | --- | --- |
| D1 §7.8 Client-side user experience (rewritten in formal style) | Still describes what the frontend does | — |
| D3 §9 Browser-side safeguards (shortened) | Correct (Web Crypto, IndexedDB, keys cleared on logout/expiry, `textContent`, CSRF header) | — |
| D4 §3.2 Client-side browser checks and SR-06 | Results | **CSP** and the review of all rendering sinks (SR-06 is PARTIAL because of this) |
| Figures from the app in D1–D4 | Screenshots and captions describe the screens correctly | A better screenshot if one is unclear |

## Fábio — infrastructure, KMS, evidence and AI documentation

| Where | Check | Add if missing |
| --- | --- | --- |
| D1 §9 Deployment and §10 Implementation status | Correct for the final demo | — |
| D3 §6 KMS layer and deletion, worked examples (new) | Correct | — |
| D4 §5 Evidence and Appendix B | Links work | **T10** (backup/restore after deletion) is still not executed |
| OpenBao unseal shares | — | Independent custody is still open (D2 §6) |
| D5 §4.9, §5.5 and your row in §6 (written with AI help) | **Read and confirm or rewrite**; then mark your row "Confirmed by Fábio" with the date | — |
| `docs/deliverables/README.md`, LaTeX build | Up to date | Rebuild the PDFs after everyone's changes |

---

## Still open for the whole team

- Date of the professor's clarification on the threshold (D2 §1): check against the original e-mail.
- Oral presentation: about 10 minutes, at most 12 slides, with AI disclosure, team roles and critical analysis.
- Final rebuild and reading of all five PDFs before submission.
