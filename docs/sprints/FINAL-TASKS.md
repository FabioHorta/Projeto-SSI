# Final tasks per member — human critical review evidence

Date: 2026-11-30. Purpose: close the gaps before submission. The assignment values human critical analysis of AI outputs, and Deliverable 5, section 6 ("Human review register") tracks actual decisions and open reviews. Each member fills their own row with 2–3 entries in this format:

> **AI suggestion / received output** → **accepted / corrected / rejected** → **reason** → **evidence (commit/file)** → **date**

Write only what you actually did or decided. Do not copy AI-generated endorsements.

---

## Tasks per deliverable (based on the assignment, not the demo app)

The assignment evaluates the **security design** of "Perdeu-se na Cloud". The application is only a demonstration and is not the reference for these reports. Each report must answer what the assignment asks for its element (i)–(v), using the team's decisions (`docs/architecture/DEC*-corrigido.pdf`) and the course material.

Assignment requirements every report must cover:
- **R-A** Security by default: secure file exchange between users and secure cloud storage.
- **R-B** Cryptographically secure deletion: a deleted file cannot be recovered.
- **R-C** Collective sharing: a file opens only when a minimum number of users (k) join; professor's clarification: "superior ou igual", Shamir suggested.
- **R-D** Two identification models: unified authentication for some users; anonymity with traceability for others.
- **R-E** All files and operations traceable and auditable with immutability guarantees, for both identification models.

Coordinators follow `docs/deliverables/README.md`. The coordinator owns the final text; supporters write or review their parts. Every report keeps its AI usage declaration at the top.

### Deliverable (i) — Detailed technical description of the system
Coordinator: **Benedita**. Support: Fábio, Chloe.

What the assignment expects: a description of how the proposed system works, detailed enough that the requirements, mechanisms and tests in (ii)–(iv) can refer to it.

| Who | What to write / check |
| --- | --- |
| Benedita | System overview, actors (owner, recipient, collective participant, institutional user, pseudonymous user, auditor, administrator), architecture diagram and trust boundaries; how each of R-A to R-E is achieved in the design. |
| Alessandra | Flows for encrypted upload/download, direct sharing, collective (k-of-n) opening and cryptographic deletion, step by step. |
| Matilde | Flows for unified (institutional) login and anonymous login with traceability: who can link a pseudonym to a person and under what conditions. |
| Daniel | Audit flow: what is logged for each operation, how immutability is obtained, who can read and verify the log. |
| Fábio | Infrastructure view: components, where data and keys live, network/TLS, key management service. |
| Chloe | Client side: what the user does and sees in each flow, what stays only in the browser (plaintext, private keys). |

### Deliverable (ii) — Functional and security requirements, threat model and attack scenarios
Coordinator: **Matilde**. Support: Alessandra, Daniel.

What the assignment expects: requirements elicited from the scenario, the characterisation of the threat model and the attack scenarios. The presentation needs one slide on security requirements and one on system/attack modelling.

| Who | What to write / check |
| --- | --- |
| Matilde | Functional requirements derived from R-A to R-E; security requirements (confidentiality, integrity, authenticity, availability, non-repudiation, anonymity, traceability, secure deletion, auditability), each with an ID and its source in the assignment. Remove anything the assignment does not need. |
| Matilde + Fábio | Cite the professor's threshold clarification with its date, and justify the k-of-n interpretation. |
| Daniel | Threat model: assets, adversaries (external attacker, malicious/curious cloud provider, malicious administrator, malicious insider participant, compromised client), trust assumptions. Attack scenarios on audit and traceability: log tampering, log deletion, de-anonymisation, repudiation. |
| Alessandra | Attack scenarios on cryptography: key theft, recovery after deletion (backups, retained keys), fewer than k participants colluding, forged/malicious shares, ciphertext tampering, metadata leakage. |
| Daniel + Alessandra | For every scenario: attacker goal, path (attack tree), affected requirement, mitigation reference to (iii), residual risk. As attackers, add or contest scenarios: this is your recorded devil's-advocate contribution. |
| Benedita | List design decisions still open and their impact. |

### Deliverable (iii) — Mapping of security technologies, controls and protocols, with justification
Coordinator: **Alessandra**. Support: Fábio, Matilde, Daniel.

What the assignment expects: for each requirement, which technology/mechanism satisfies it and why; cryptographic primitives should be the ones taught in the course; non-taught technologies must be justified.

| Who | What to write / check |
| --- | --- |
| Alessandra | Traceability table: every security requirement from (ii) → mechanism. Justify AES-256-GCM (confidentiality + integrity), RSA-OAEP (key protection), ECDSA/digital signatures (authenticity, non-repudiation), SHA-256, Shamir's Secret Sharing (R-C), crypto deletion by destroying per-file keys (R-B). Compare with rejected alternatives (e.g. CBC/CFB) and cite the lecture where each was taught. |
| Matilde | Mechanisms for R-D: OIDC/SSO for unified login; pseudonymous challenge-response with a key pair; how traceability is preserved without revealing identity; sessions and access control. |
| Daniel | Mechanisms for R-E: hash chain, signed checkpoints, external copy; what each guarantees and what it does not. |
| Fábio | Supporting controls: TLS, key management service, least privilege, secret handling. Justify each non-taught product (OpenBao, Authentik, Supabase, MinIO) per the assignment rule. |
| Chloe | Client-side controls: local encryption before upload, private-key protection in the browser, safe display of untrusted data. |

### Deliverable (iv) — Tests to validate the requirements, especially security requirements
Coordinator: **Daniel**. Support: Alessandra, Matilde; Fábio, Chloe.

What the assignment expects: the definition of the tests needed to show each requirement is satisfied. These are designed tests (procedure + expected result), not app results.

| Who | What to write / check |
| --- | --- |
| Daniel | Requirements-to-tests matrix: every requirement in (ii) has at least one test; each test has preconditions, steps, expected result and pass criterion. Audit tests: modified/deleted log entry is detected, operations of pseudonymous users remain traceable. |
| Alessandra | Crypto tests: tampered ciphertext is rejected; k-1 shares cannot recover the key, k shares can; forged share is detected; after deletion the file cannot be decrypted, including from backups. |
| Matilde | Identity tests: unified login works; anonymous user cannot be identified by unauthorised parties but can be traced by the authorised process; replayed/expired challenge rejected; unauthorised user cannot access a file. |
| Fábio | Infrastructure tests: no plaintext traffic, storage holds only ciphertext, services cannot read keys they do not need. |
| Chloe | Client tests: plaintext and private keys never leave the browser; malicious filenames are displayed safely. |

### Deliverable (v) — Main prompts, outputs and discussion
Coordinators for AI-assisted product-quality justification: **Benedita and Fábio**. Critical analysis: Matilde, Chloe, Alessandra and Daniel. Daniel's own AI assistance is disclosed in [Deliverable 5](../deliverables/05-ai-usage/REPORT.md). The group still needs to confirm the rule applicable to that use.

What the assignment expects: the main prompts, the outputs and the human discussion, reported in proportion to use, including human contribution before and after each interaction. The presentation needs a slide on this element, a slide justifying changes to chatbot suggestions and a critical analysis slide.

| Who | What to write / check |
| --- | --- |
| Fábio | Select his main prompts, summarise outputs, and for each say what was accepted, changed or rejected and why. |
| Benedita | Same for her prompts (decisions/consolidation work), including the outcome of AI review points R01–R06 on her decisions. |
| Matilde, Chloe, Alessandra, Daniel | Each critiques at least 2 AI outputs they received (requirements, threats, mechanisms or tests): what was wrong or missing, what was changed. Fill your row in §6. |
| Benedita + Fábio | Final critical analysis: where AI helped, where it was wrong, how the role split reduced bias. |

### Presentation
Owner: **Benedita** (spokesperson). Max 12 slides, ~10 minutes, assignment §1.5 order: title/members, AI declaration, roles, (v), (i), (ii) requirements, (ii) system/attack model, (iii), (iv), changes to chatbot suggestions, critical analysis, thanks/questions. Each member gives Benedita one line for the roles slide and one "suggestion I changed" example.

---

## Benedita — spokesperson, AI user, architecture

**Evidence already available**
- Evolution `docs/history/architecture/decisoes.docx` → `Decisoes_Consolidadas.docx` → `docs/architecture/DEC*-corrigido.pdf`.
- First version said "CBC → só verifica integridade por si só?"; consolidated version corrects it (CBC/CFB give no integrity; Encrypt-then-MAC needed).
- Added in consolidation: GCM is not an authorship signature; encrypted filename/MIME; rollback protection with signed manifest; ngrok visibility note.
- 2026-11-30 contract commits: aligned `integration/FRONTEND-HANDOFF-CONTRACT.md` with Alessandra's real signatures (userId/ownerId/store/vault, real error classes, fetch moved to Chloe's client).
- AI review points R01–R06 on her consolidated document (`docs/history/meetings/SPRINT-01-MEETING-NOTES.md`).

**To do**
1. For each of R01–R06, state whether the `DEC*-corrigido` versions accepted, changed or rejected it, and why. This is the strongest "AI suggested, human decided" example.
2. Fill the Benedita row in Deliverable 5 §6 with the CBC correction, the contract correction and the R01–R06 outcomes.
3. Add her missing AI interaction records to `docs/deliverables/05-ai-usage/benedita-interactions/` (only one exists; Fábio has ~25).
4. Build the presentation (max 12 slides, assignment §1.5), including the roles slide.
5. Read reports 1–5 and record the architecture/coverage review.

## Fábio — AI user, infrastructure and integration

**Evidence already available**
- Decisions after AI explanation: OIDC option B + Authentik, OpenBao Transit, Supabase checkpoints, upload limits, sharing policy (sprint 01 notes, "Confirmed decisions").
- Raised the workload problem for Matilde and Chloe → redistribution (M03/M05).
- Deliverable 5 §5.1: rejected index (EXPLAIN evidence), Shamir removal reversed, isolated OpenBao, separate Authentik client, refused AI writing Chloe's frontend, kept `.env.auth` separate.
- AI errors caught: wrong test baseline, lost demo unseal key, deletion privilege bug found by the real-service E2E.

**To do**
1. Confirm each row of §5.1 and add *why* for decisions that are recorded only as "okay podes" (approval is not review).
2. Fill the Fábio row in §6 (infrastructure, KMS, evidence boundaries).
3. Confirm the 5 main prompts in §5.2.
4. Attach the professor's threshold email with its date (sprint 01 notes say the date is missing).
5. Update the root `README.md` "Current status" and `CURRENT-INTEGRATION.md` (sharing, collective approval and anonymous login are now merged).
6. Rehearse the demo and record a backup video.

## Matilde — reviewer, backend/auth

**Evidence already available**
- `fcebedc` (2026-11-30): implemented by hand a received review: max 5 anonymous-challenge attempts, challenge consumed at the limit (brute-force protection), new migration and tests.
- Sessions + CSRF, `fix(auth): return 503 on /auth/me`, password/JWT retirement plan (`backend/docs/password-jwt-retirement.md`) following the team decision.
- Sharing, collective approval, deletion request and anonymous login with traceability (2026-11-30).

**To do**
1. Fill the Matilde row in §6: what the received review said, what she changed, what she disagreed with, and why. Describe `fcebedc` properly (its commit message does not).
2. Review the AI-generated OIDC callback, key registration and migrations (listed as pending in `CURRENT-INTEGRATION.md`) and record accepted/corrected/rejected.
3. Review the authentication parts of reports 2 and 3.

## Alessandra — attacker, cryptography

**Evidence already available**
- Crypto library with 26 own tests; `lockKeyVault` and fetch removal in response to Benedita's contract (2026-11-30); collective policy draft.
- Note: the 7 integration corrections in `docs/reviews/CRYPTO-INTEGRATION-2026-11-27.md` were AI-assisted by Fábio and **do not count as her review**.

**To do (attacker role has no recorded evidence yet)**
1. Write an attack analysis on the crypto design: forged Shamir threshold/index headers, nonce reuse, wrong/malicious share submission (R02), key retention after deletion, metadata leakage. For each: does the design stop it, and what is the residual risk?
2. Review the AI's integration corrections to her code and record accepted/corrected/rejected.
3. Record Alessandra's decision on the metadata-route trade-off (§5.1). Daniel confirmed his on 2026-12-01.
4. Fill the Alessandra row in §6 and contribute to the attack scenarios in report 2.

## Chloe — reviewer, frontend

**Evidence already available**
- Mock UI, styling, download for fake files, `frontend/api/client.js`.
- Note: the 4 defects fixed in her frontend were fixed by AI and **do not count as her review**.

**To do (no recorded critique yet)**
1. Review Benedita's frontend handoff contract against her client and record what was wrong or unclear.
2. Review the 4 AI fixes to her code: accept or reject each, with a reason.
3. Review the browser parts of report 3 (key handling, safe rendering/XSS) and fill the Chloe row in §6.

## Daniel — attacker, audit and security tests

**Original snapshot (2026-11-30).** The sprint notes recorded Supabase administration, KMS destruction/recovery tests and denial/threshold/deletion validation as open. For the integrated documentation and current scope, see the [Daniel handoff](DANIEL-HANDOFF.md).

**Original tasks**
1. Hand over any unpublished work now.
2. Write the attacker review of the threat model and attack scenarios in report 2: add or contest at least 3–5 scenarios.
3. Review the audit design (hash chain, Supabase checkpoints, DEC6): what can an admin or attacker still do (deletion of checkpoints, missing-checkpoint detection, signing-key compromise)?
4. Review report 4 (validation plan): mark which security tests are missing or weak.
5. **Status on 2026-12-01:** Daniel confirmed his metadata decision and both entries in section 6. Alessandra's confirmation on the metadata route and group confirmation of the AI-use rule remain pending.

---

## Team checklist before submission

- [ ] §6 of Deliverable 5 has no *Pending* rows.
- [ ] Remove or resolve "human review pending" sentences in reports 1–4 once the review is recorded.
- [ ] Professor's threshold clarification cited with date in report 2.
- [ ] Every member can explain their role and one decision they changed (presentation slide).
- [ ] Slides ≤ 12, ~10 minutes, demo ≤ 1 minute (with backup video).
