# Fábio — integration, validation and evidence session

Date: 2026-12-01 to 2026-12-04. AI user: Fábio. Tool: Claude Code (VS Code extension). Model/version: Claude Opus 5.5 (`claude-opus-5-5`).

Project: **Perdeu-se na Cloud**, Computer Systems Security, UBI, 2026/27.

## Scope and recording method

This record covers one long Claude Code session used to integrate the other members' branches, rerun the validation plan and produce evidence for Deliverable 4. Human prompts are quoted verbatim in Portuguese, as typed. AI responses are **summaries**, labelled as such. Administrative messages (progress questions, "sim", "podes fazer") are kept only where they approved an action. No credentials appear here; synthetic test passwords, invitations and session cookies stayed in `secrets/` and were checked to be absent from every evidence file.

The record was drafted by the AI from the session and **has not yet been confirmed by Fábio**. Statements about what the AI got wrong are taken from the session itself, not added afterwards.

## Implementation context

On 2026-12-01 the team had a working demo, five draft reports and several unmerged branches. Daniel had written his audit and validation documentation but had no commits on `main`. One archived browser assertion (T11, cookie replay after logout) had failed and its cause was unknown.

## 01 — Analyse Daniel's work and the project state

**Human prompt — verbatim**

> analisa o que o daniel fez e como esta o projeto neste momento o que ainda falta ou o que esta a mais

**AI response — summary**

Found Daniel's four commits on two remote branches (documentation only, no code), one of them a duplicate. Flagged that he declared OpenAI Codex use although the reports said only Fábio and Benedita used AI, that his §6 critical review was written as "prepared for Daniel's decision", and that compiled PDFs were committed as build output.

**Technical decisions and corrections**

Fábio approved merging the non-duplicate branch without the compiled PDFs and deleting the duplicate branch.

## 02 — Is anything missing in code and evidence?

**Human prompt — verbatim**

> okay de resto em relacao ao codigo e provas para meter nos relatorios esta tudo ou metias mais alguma coisa

**AI response — summary**

Mapped every SR record in Deliverable 4 to its observation (PASS, PARTIAL, FAIL, INSUFFICIENT, NOT EXECUTED) and proposed, in priority order: resolve the T11 FAIL; add cheap probes for SR-07, SR-11, SR-15, SR-10 and SR-19; leave hosted-Supabase custody, alerts and backup/restore as declared limitations.

**Technical decisions and corrections**

- **The AI's first T11 diagnosis was wrong.** It concluded that the browser replay request also carried the profile's newer cookie and changed the test to use an isolated request context. The final browser run still failed.
- **The second diagnosis was found by evidence, not by reasoning.** A deliberately invalid cookie sent through the same Playwright path returned 401, so the server was correct. The real cause was that the persistent browser profile held `__Host-session` cookies for two origins (localhost and the ngrok domain), and the test picked a still-valid session from the other origin. The fix reads only the tested origin's cookie. The report text that repeated the first, wrong explanation was corrected.

**Validation and evidence**

[89-security-probes.txt](../../04-validation-plan/evidence/2026-12-01-complete-demo/89-security-probes.txt), [final browser run](../../04-validation-plan/evidence/2026-12-01-final-demo/results.json) (26/26, including old-cookie replay rejected with 401).

## 03 — Defects found by the new tests

**Human prompts — verbatim**

> sim

> podes continuar

> faz isso e depois os devidos testes e coloca tbm para os relatorios como prova

**AI response — summary**

Wrote live probes and tests: HTTP probes for SR-05, SR-07, SR-11 and SR-19; an exhaustive Shamir 3-of-5 test; audit reorder and fork tests; an SR-18 collective-deletion check; and opt-in fault injection that stops the demo's OpenBao or MinIO during a deletion.

**Technical decisions and corrections**

The tests exposed two real defects, both fixed with a regression check:

1. **OIDC login failed with 503** when an identity's display name was already held by another issuer/subject (for example after the issuer URL changed). The callback now leaves the name unset; identities are never merged.
2. **An expired collective deletion request blocked the file forever.** Every later request returned 409, contrary to DEC4 ("an expired quorum neither deletes nor blocks"). Expired requests now close as `EXPIRED` with an audit event.

The probes also showed that a test owner had reached the per-owner quota of 20 shared files. The AI recognised this as a working control, not a bug, and used fresh synthetic accounts instead of deleting data behind the application. It noted that the quota is reported with the misleading code `UPLOAD_CONFLICT`; this was left unchanged because it would alter the frontend contract close to submission.

**Validation and evidence**

[90-shamir-3of5-exhaustive.txt](../../04-validation-plan/evidence/2026-12-01-complete-demo/90-shamir-3of5-exhaustive.txt), [91-audit-reorder-fork.txt](../../04-validation-plan/evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt), [controls-results.json](../../04-validation-plan/evidence/2026-12-01-final-demo/controls-results.json) (17/17, including both outage cases), clean collection in [evidence/2026-12-03](../../04-validation-plan/evidence/2026-12-03/INDEX.md).

## 04 — External checkpoint custody

**Human prompts — verbatim**

> nao pode ficar numa db local minha e rodar pelo ngrok so para testes?

> ah okay era para ser outra pessoa diferente?

> entao pq?

**AI response — summary**

Explained that a local Supabase would test the mechanism (insert-only uploader, verifier detects rollback) but not independent custody: if the same person administers the application log and the checkpoints, both can be rewritten consistently and detection fails. ngrok was not needed for that test. It drafted a request asking Daniel to create the project in his own account and hand over only an insert-only credential.

**Technical decisions and corrections**

Fábio sent the request; Daniel created the hosted project and recorded the permission tests himself. The AI did not stand up a local substitute, because the only local Supabase container belonged to another project.

## 05 — Integrating the other members' branches

**Human prompts — verbatim**

> a matilde quer fazer um pr e nao esta a conseguir e o dani ja esta fez coisas tb

> podes avancar

> podesja liguei o docker e da me as msg para cada um

**AI response — summary**

Found that Matilde's merged PR #9 had edited the generated Overleaf `.tex` files rather than the `REPORT.md` sources, so the next build would have erased her changes. Ported her edits into the sources, then merged Daniel's two branches and Alessandra's `crypto` branch, and wrote a message for each member.

**Technical decisions and corrections**

- Matilde's new SR-20 row had only its first cell, which breaks the LaTeX table. The AI completed it with "at least `k` distinct authorised participants (r ≥ k)" and asked Matilde to confirm the wording. **This text is AI-written until she confirms it.**
- **Alessandra's branch passed all 159 unit tests but broke the anonymous login in the browser.** Her change required new arguments, and `frontend/main.js` still used the old calls. Only the live browser run showed it. The AI fixed `main.js` and confirmed both an existing-vault login and a new enrolment in the browser (26/26 each).
- The AI committed that fix under the wrong commit message (a PowerShell quoting error split the intended message). The commit was already pushed, so the history was not rewritten; the next commit message explains it.

**Validation and evidence**

Merged `main`: backend 430, frontend 159, owner-flow E2E 26/26 and the three demo scenarios pass; the five PDFs compile.

## Implementation results and limits

Implemented and verified in this session: the two defect fixes above; the T11 test fix; new probes and tests for SR-05, SR-07, SR-10, SR-11, SR-15, SR-18 and SR-19; fault injection for SR-18; integration of Matilde's, Daniel's and Alessandra's work.

Not done: hosted alerts and monitoring (T16), audit continuity during an outage (SR-17) and a full backup/restore exercise (SR-09) remain declared limitations. Deliverable 4 has not yet been realigned with the SR numbering Matilde introduced (SR-16 withdrawn, SR-20 to SR-25 added).

## Human critical review — pending

| Review topic | Human reviewer | Decision and justification | Evidence/date |
| --- | --- | --- | --- |
| Accuracy of this record and of the "AI was wrong" statements | Fábio | Pending | Pending |
| SR-20 wording completed by the AI | Matilde | Pending | Pending |
| `main.js` fix to the anonymous login after the `crypto` merge | Alessandra | Pending | Pending |
| OIDC display-name and expired-deletion fixes | Matilde (auth) / Fábio (deletion) | Pending | Pending |

Record actual human corrections, accepted/rejected technical suggestions, and supporting validation after review. Do not describe pending reviews as completed.
