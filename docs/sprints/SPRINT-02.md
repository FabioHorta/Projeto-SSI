# Sprint 02

Period: starts 2026-11-30; end date to be agreed by the team (before the Moodle submission deadline).

## Goal

Turn the working system into the **graded deliverables**. The assignment (sections 1.2–1.3) grades five
documents (i)–(v) and a presentation of about 10 minutes with no more than 12 slides; code is supporting evidence. By the end of this sprint:

1. every report has human-written sections from its owners, plus an independent critique of the AI drafts;
2. the frontend contract is signed and the browser demo works end to end;
3. the five PDFs and the slides are ready for a final read-through.

**Role rule:** only Benedita and Fábio use AI. Alessandra and Daniel (attackers) and Matilde and Chloe (reviewers)
write their parts **by hand, without AI**. Every section carries `<!-- author: X; reviewer: Y -->`
(see [docs/latex/README.md](../latex/README.md)).

## Starting point (main `3f8ddbe`)

- Merged: backend, infrastructure and lifecycle workers, envelopes and WORM anchor, crypto (`lockKeyVault`, no `fetch`, Shamir library), frontend contract and demo walkthrough.
- Evidence: [2026-11-30 evidence pack](../deliverables/04-validation-plan/evidence/2026-11-30/INDEX.md). All suites PASS: backend 404, infra 78, security 25, frontend 36 (82 after the crypto merge), E2E 25/25, and the isolated demo (login, envelopes, WORM).
- LaTeX: `python docs/latex/build.py` builds the five PDFs from the Markdown reports.
- Not merged: `frontend` branch (`frontend/api/client.js`). It predates the contract (uses `/auth/me`, bearer tokens and its own `operationId`).

## Tasks

### Integration (do first: Chloe is blocked until the contract is signed)

| Task | Owner | Dependencies | Acceptance criteria | Status |
| --- | --- | --- | --- | --- |
| Sign the frontend contract | Alessandra, Matilde, Chloe, Fábio | None | Sign-off table in `integration/FRONTEND-HANDOFF-CONTRACT.md` has a date and commit for each | Not started |
| Decide on `discardUnregisteredVault` (add it to the contract or stop exporting it) | Benedita, Alessandra | None | Contract and `owner-flow.js` export the same names | Not started |
| Rewrite `frontend/api/client.js` from the contract: `getCurrentSession()` on `/auth/session`, `credentials: "same-origin"`, `buildUploadRequest`, the `api` adapter for key registration | Chloe | Contract signed | Lint and tests pass; no `/auth/me`, bearer tokens or self-generated `operationId` | Not started |
| Wire the UI to `owner-flow.js` (login, key registration/unlock, upload, list, download, logout with `lockKeyVault`) | Chloe | Client rewritten | Owner uploads and downloads the same bytes at `https://localhost:18443` | Not started |
| Run the browser demo rehearsal | Benedita (owner), Chloe (driver) | UI wired | Every step in `docs/presentation/BROWSER-DEMO-WALKTHROUGH.md` marked with real evidence | Not started |
| Confirm removal of the password/JWT prototype and legacy tables | Matilde | None | Written yes or no; only removed after a yes | Not started |

### Written deliverables (by hand for the four non-AI members)

| Task | Owner | Dependencies | Acceptance criteria | Status |
| --- | --- | --- | --- | --- |
| (iii) Crypto design: key hierarchy, why AES-256-GCM / RSA-OAEP-3072 / ECDSA P-256 / PBKDF2, Shamir k-of-n, rejected alternatives | Alessandra | None | Section with author/reviewer line; consistent with `params.js` | In progress (Shamir library paragraph added) |
| (ii) Attack scenarios on the crypto (stolen password, envelope reuse, collusion below k, compromised key) | Alessandra | None | Each scenario has an SR link and a mitigation in (iii) | Not started |
| (iv) Test definitions: for each security requirement, procedure, expected result, acceptance criterion and evidence file | Daniel | Evidence pack | Every SR has at least one test; evidence cited by file name | Not started |
| (ii) Attack scenarios on audit and storage (log tampering, checkpoint deletion, malicious admin) and the test that detects each | Daniel | None | Linked to (iv) test IDs | Not started |
| (ii) Authentication and session requirements, OIDC flow, CSRF, anonymity vs. traceability | Matilde | None | Section with author/reviewer line | Not started |
| (v) Independent critique of the AI drafts of (ii) and (iii) | Matilde | Drafts | List of errors/changes, added to the table in report 5, section 5.1 | Not started |
| (i) User flows: upload, share, download, delete; client-side vs. server-side; security error messages | Chloe | None | Section with author/reviewer line | Not started |
| (v) Independent critique of the AI drafts of (i) and (iv) | Chloe | Drafts | Added to the table in report 5, section 5.1 | Not started |
| (i) Architecture and coordination; consistency across the five reports | Benedita | Sections above | Identifiers (FR/SR/AT/T) match across reports | Not started |
| (i)/(iii) Infrastructure: storage, KMS, cryptographic deletion, WORM anchor | Fábio | None | Diagrams added; matches the evidence pack | Not started |
| (v) Confirm the rejected-suggestions table (5.1) and main prompts (5.2) | Fábio, Benedita | Critiques | Each row confirmed by a human | Not started |

### Presentation and submission

| Task | Owner | Dependencies | Acceptance criteria | Status |
| --- | --- | --- | --- | --- |
| Slides (no more than 12, about 10 minutes, section 1.5 structure) | Benedita | Reports drafted | Includes the AI declaration, roles, (i)–(v), changed AI suggestions and critical analysis slides | Not started |
| AI slides: declaration, element (v), changed chatbot suggestions | Fábio | 5.1 confirmed | Handed to Benedita | Not started |
| Re-run the evidence (`infra/collect-evidence.py`) on the final commit | Daniel | Final merge | New dated folder, all PASS | Not started |
| Build the PDFs and read them through | Everyone | All sections | No missing sections or broken tables; AI declaration on reports (i)–(iv) | Not started |
| Check Moodle filenames, format and deadline (each late day costs 0.5) | Benedita | None | Written in this file | Not started |

## Integration

- Agreed interfaces: `integration/FRONTEND-HANDOFF-CONTRACT.md` (version 1 candidate, pending sign-off); `docs/architecture/OWNER-ONLY-CONTRACT.md`.
- Components to integrate: Chloe's API client and UI with `frontend/crypto/src/owner-flow.js` and the backend file and session routes.
- Checks and results: frontend tests, crypto gate, ESLint, Ruff, quality gate, E2E and demo scenarios (see evidence pack).

## Review and retrospective

- Completed work:
- Problems encountered:
- Decisions and next actions:
- AI contributions and human review: record in deliverable 5.
