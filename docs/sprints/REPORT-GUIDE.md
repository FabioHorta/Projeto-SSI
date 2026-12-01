# Report guide — what each member writes, why, how, and why this design

Date: 2026-11-30. Companion to [FINAL-TASKS.md](FINAL-TASKS.md).

This guide is about the **assignment**, not the app. The course assesses security engineering: eliciting requirements, modelling threats, mapping requirements to mechanisms, using cryptography correctly and specifying validation tests. The app is a proof of concept; screenshots of it may be used as **evidence** under a design statement, always with a caption naming the requirement they demonstrate.

Every member should be able to answer, for their part: *What problem does this solve? Which requirement? Why this mechanism and not the alternative? What does it NOT guarantee?* The last question is where most marks are won or lost: honest limits show understanding.

---

## 0. The engineering chain (read this first)

The five reports are one chain. If a link is missing, the professor sees it immediately.

```
Assignment text ──► (ii) Requirements ──► (ii) Threats/attacks ──► (iii) Mechanisms ──► (iv) Tests
     R-A..R-E          FR-xx / SR-xx           T-xx (attacks SR-xx)    M-xx (satisfies SR-xx,   V-xx (proves SR-xx,
                                                                       mitigates T-xx)          tries T-xx)
(i) describes the system that contains all the M-xx.   (v) shows how AI helped and how humans corrected it.
```

Rules for the whole team:
1. **Every SR comes from the assignment** (quote the sentence) or from a threat. No orphan requirements.
2. **Every SR has ≥1 mechanism in (iii) and ≥1 test in (iv).** Use the same IDs everywhere.
3. **Every threat has an attacker, a path, a target SR, a mitigation and a residual risk.**
4. **Use course primitives** (AES, RSA, ECDSA, SHA-256, Shamir, PKI/signatures). Products not taught (OpenBao, Authentik, Supabase, MinIO) get one paragraph of justification each.
5. **Never claim more than the design gives** (see "terminology traps" at the end).

### The five assignment requirements

| ID | Assignment sentence (paraphrased) | Team decision |
| --- | --- | --- |
| R-A | Security by default; secure exchange and secure cloud storage | DEC-01 client-side encryption, DEC-02 key management, DEC-07 infrastructure |
| R-B | Deleted files must not be recoverable, cryptographically | DEC-04 crypto-shredding with per-file KMS key |
| R-C | File opens only when a minimum number of users join (professor: "superior ou igual", Shamir) | DEC-03 Shamir k-of-n |
| R-D | Unified authentication for some; anonymity with traceability for others | DEC-05 OIDC + pseudonymous ECDSA identities |
| R-E | All files and operations traceable and auditable with immutability, for both identity models | DEC-06 hash chain + signed external checkpoints |

---

## 1. Deliverable (i) — Technical description

**Coordinator: Benedita.** Goal: describe the proposed system so precisely that (ii)–(iv) can point at its parts.

### Benedita — overview, actors, architecture, trust boundaries
- **What:** system purpose (intelligence agency, sensitive files), actors, component diagram, trust boundaries, and one paragraph per R-A..R-E saying which decision answers it.
- **Why:** the professor reads (i) first; if the structure is unclear, nothing else lands. Trust boundaries are what the threat model in (ii) attacks.
- **How:** actors = institutional user, pseudonymous user (confidential source), file owner, direct recipient, collective participant, auditor, system administrator, KMS. Draw boundaries: *browser (trusted by its user)* | *network/ngrok (untrusted)* | *backend (honest-but-curious)* | *storage/DB (untrusted for confidentiality)* | *KMS (trusted for key destruction)* | *external audit store (independent)*.
- **Design rationale to explain:** the central idea is **"the server never sees plaintext or file keys"**. Everything follows from it: encryption must be in the browser (DEC-01), keys must be wrapped for users (DEC-02), sharing must happen through wrapped keys or shares (DEC-03), and deletion must destroy keys rather than trust storage deletion (DEC-04).
- **Defence questions:** "Why not let the server encrypt?" → then a compromised server or admin reads everything; the agency handles sensitive data, so security by default means the provider is not trusted with plaintext.

### Alessandra — file flows (upload, download, direct share, collective open, deletion)
- **What:** step-by-step flows, each with what is sent, what is stored and who holds which key.
- **How (upload):** browser generates random 256-bit DEK and 96-bit nonce → AES-256-GCM over content, with AAD = file ID + revision + format version → filename/MIME encrypted separately → DEK wrapped with owner's RSA-OAEP-3072 public key → signed manifest (ECDSA) → server adds an outer layer with a per-file KMS key (KE) → ciphertext to object storage, metadata to DB.
- **How (download):** auth → authorisation → KMS removes the KE layer → client receives ciphertext + RSA-wrapped DEK → private key unwraps DEK locally → decrypt and verify tag.
- **Why two layers (RSA + KE):** RSA wrapping gives *confidentiality from the server*; the KE layer gives *deletability* (destroy one key in the KMS and every copy of the wrapped DEK, including in backups, becomes useless). Each layer solves a different requirement (R-A vs R-B).

### Matilde — identity flows
- **What:** institutional login (OIDC Authorization Code + PKCE) and pseudonymous enrolment and login (invitation, ECDSA key, signed challenge).
- **Why two models:** R-D literally requires both. A real agency has known employees (accountability by name) and confidential sources (must not reveal civil identity).
- **Key point to explain:** traceability for pseudonymous users = **all actions are linked to one persistent pseudonymous identity** (e.g. `anon-7F42`), proven by its signature key. The system can say "the same identity did these 4 operations"; it cannot say who the person is. This is a deliberate design choice (see (iii)).

### Daniel — audit flow
- **What:** which events are logged (login, upload, download, share, collective approval, deletion request and confirmations, denials), what each record contains (opaque IDs, never filenames), how records are chained and checkpointed, who verifies.

### Fábio — infrastructure
- **What:** components and where they run, what is exposed (only the HTTPS front door), internal networks, TLS, secrets, KMS placement, external audit store.
- **Why:** DEC-07 problem: services like PostgreSQL/MinIO directly on the internet are an attack surface. Only one public entry point; everything else internal and least-privilege.
- **Note:** say explicitly the deployment is a **demonstration environment** (one PC + ngrok), and what a production deployment would change.

### Chloe — user/client view
- **What:** what the user sees and does in each flow, and what never leaves the browser (plaintext, DEK, private keys, Shamir shares in clear). Screenshots of the demo go here with captions.

---

## 2. Deliverable (ii) — Requirements, threat model, attack scenarios

**Coordinator: Matilde.** This is the base of everything; do it first.

### Matilde — functional and security requirements
- **What:** FR list (upload, download, direct share, collective share, collective open, delete, institutional login, pseudonymous login, audit view/verify) and SR list.
- **How:** for each SR: ID, statement ("The system shall…"), property (C/I/A, authenticity, non-repudiation, anonymity, traceability, secure deletion, auditability), source (assignment sentence or threat ID), priority. Example:
  - *SR-01* The server shall never receive file content or file keys in plaintext. Source: R-A ("segurança por defeito"). Property: confidentiality.
  - *SR-07* A collectively shared file shall be decryptable only when ≥ k distinct authorised participants contribute. Source: R-C + professor's clarification.
  - *SR-09* A deleted file shall be unrecoverable from any system-controlled copy, including backups. Source: R-B.
  - *SR-11* Operations of pseudonymous users shall be linkable to a persistent pseudonymous identity without revealing civil identity. Source: R-D.
  - *SR-13* Any modification, deletion or truncation of audit records shall be detectable. Source: R-E.
- **Why:** requirements are what the professor grades against first ("elicitação de requisitos de segurança"). Ambiguities must be resolved explicitly.
- **Must include:** the professor's threshold clarification with **date**, and why "inferior ou igual" in the text cannot be a workable policy (any smaller group could open the file, so a threshold would protect nothing).

### Daniel — threat model + audit/identity attacks (attacker role)
- **What:** assets (file content, DEKs, private keys, shares, audit log, pseudonym-person link), adversaries, assumptions, and attack scenarios.
- **Adversaries:** external network attacker; curious/compromised cloud storage; malicious system administrator; malicious insider participant; compromised user device; colluding participants (< k).
- **Attack scenarios to write (each: goal, path/attack tree, SR attacked, mitigation M-xx, residual risk):**
  1. Admin edits/deletes an audit record to hide a download → hash chain breaks; deleting the tail is caught only by the external checkpoint. *Residual:* events after the last checkpoint.
  2. Admin deletes the external checkpoints → mitigated by insert-only identity and an independent administrator. *Residual:* trust in that administrator.
  3. De-anonymisation of a pseudonymous user by correlation (IP via ngrok, timing, file content) → *Residual:* the design gives pseudonymity at application level, not network anonymity. **Say this honestly.**
  4. Repudiation: a user denies having requested deletion → mitigated by ECDSA-signed requests stored in audit.
  5. Session theft / CSRF → HttpOnly/Secure/SameSite cookies + CSRF token.
- **Why it matters:** the assignment explicitly suggests attackers as "devil's advocate" roles. Your contribution must be visible and must *challenge* the design, not repeat it.

### Alessandra — cryptographic attacks (attacker role)
1. **Fewer than k participants collude** → Shamir: k-1 shares reveal nothing about the secret. *Residual:* none mathematically, if implemented correctly.
2. **Malicious participant submits a wrong share** → reconstruction gives a wrong key; GCM tag fails, so it is detected but not attributed. Mitigation: signed contributions; retry with others. *Residual:* denial of service by an insider.
3. **Forged share headers (threshold/index)** → validate threshold, index, duplicates and distribution version.
4. **Recovery after deletion from backups** → crypto-shredding: backups hold only KE-protected material. *Residual:* KMS's own backups/snapshots; copies a user already decrypted and kept.
5. **Nonce reuse in AES-GCM** → catastrophic (leaks XOR of plaintexts and allows forgery). Mitigation: random 96-bit nonce per encryption with a fresh DEK per file.
6. **Ciphertext tampering or rollback to an older version** → GCM tag + AAD bind content to ID/revision; rollback needs the signed manifest anchored in the audit.
7. **Metadata leakage** → names/MIME encrypted, but size, timing, owner ID and sharing graph remain visible. State this as residual.
8. **Harvest now, decrypt later (quantum)** → RSA/ECDSA are vulnerable; future hybrid ML-KEM noted.

### Benedita — open decisions
List what is still open (e.g. KMS backup policy, external administrator) and its impact on which SR.

---

## 3. Deliverable (iii) — Mechanisms, with justification

**Coordinator: Alessandra.** The core: *requirement → mechanism → why this one → alternatives rejected → limits*.

### Alessandra — cryptographic mechanisms
| Requirement | Mechanism | Why this | Rejected alternative and why |
| --- | --- | --- | --- |
| Confidentiality + integrity of content (SR-01) | AES-256-GCM, random 256-bit DEK per file, 96-bit nonce, 128-bit tag, AAD = ID+revision+version | AEAD: one primitive gives confidentiality and tamper detection; native in Web Crypto | AES-CBC/CFB: no integrity on their own, need Encrypt-then-MAC (more complexity, more error risk). ChaCha20-Poly1305: equivalent properties, but less available in Web Crypto |
| Key protection / recovery (SR-02) | RSA-OAEP-SHA-256, 3072-bit, wrapping the DEK | Taught in class; server stores only wrapped keys; ~128-bit security | ECDH P-256 + HKDF: more compact but needs another encapsulation protocol; rejected for simplicity and didactic coherence |
| Private key at rest in the browser | PBKDF2-HMAC-SHA-256, 600 000 iterations | Native in Web Crypto, no extra dependencies | Argon2id is stronger against GPU attacks but needs WASM; recorded as a known trade-off |
| Authorship / non-repudiation (SR-xx) | ECDSA P-256 signatures on manifests and requests | GCM proves integrity, not *who*; signatures bind actions to a key | HMAC: shared key, so no non-repudiation |
| Collective opening (SR-07) | Shamir's Secret Sharing k-of-n over the DEK; each share RSA-wrapped per participant; 2 ≤ k ≤ n ≤ 10; owner is a participant | Information-theoretic: < k shares reveal nothing; flexible threshold | Encrypting the file k times in a chain/nested: fixed set of people, not "any k of n". Giving the full key to a trusted server: single point of compromise, and violates SR-01 |
| No threshold bypass | Collective files have **no** individually recoverable full DEK | Otherwise one person opens it alone and R-C is pointless | — |
| Secure deletion (SR-09) | Crypto-shredding: per-file KMS key KE wraps the RSA-wrapped DEK/shares; deletion destroys KE (non-exportable) | Storage deletion cannot reach backups, snapshots or old versions; destroying one small key makes every copy useless | Overwriting/"secure erase" of objects: impossible to guarantee in cloud/object storage with versioning and backups |
| Collective deletion | Owner + k-1 other participants sign the deletion | Same quorum logic as opening, so one person cannot destroy shared evidence | — |

**§10 Course alignment:** for each primitive, cite the lecture/lab where it was taught. This is explicitly expected by the assignment.

### Matilde — identity and access mechanisms
- **OIDC Authorization Code + PKCE (Authentik):** delegates institutional authentication to an identity provider instead of building our own password system. PKCE stops interception of the authorisation code; `state` stops CSRF on the callback; `nonce` stops ID-token replay. *Rejected:* own password + JWT in localStorage → reinvents authentication and exposes tokens to XSS.
- **Sessions:** server-side, cookie `Secure; HttpOnly; SameSite`, plus CSRF token. Why: JavaScript cannot read the cookie, so XSS cannot steal it.
- **Pseudonymous identity:** browser generates ECDSA P-256 key; invitation-controlled enrolment; login = sign a single-use, short-lived (2 min) challenge bound to the session; limited attempts. Why: proves possession of the key without any civil identity, and every action is linked to that key → traceability (R-D).
- **Why pseudonymity and not full anonymity:** fully anonymous, unauthenticated access cannot satisfy "rastreabilidade". Pseudonymity is the point that satisfies both halves of R-D.
- **Design choice to defend:** there is **no** reversible "unmask" mechanism. Adding escrow of real identities would weaken anonymity and create a high-value target. If the professor expects lawful de-anonymisation, explain it as an optional extension (identity escrowed with threshold control) and its cost.
- **Authorisation:** owner derived from the session, never from client input; deny by default.

### Daniel — audit mechanisms
- **Hash chain:** `H_i = SHA-256(i ‖ H_{i-1} ‖ R_i)` over a canonical record. Changing or removing any record breaks every following hash.
- **Signed checkpoints (ECDSA):** periodically sign (chain ID, sequence, H_i). Proves the server produced this state.
- **External checkpoints (Supabase, insert-only identity, independent administrator):** an admin who rewrites the whole chain locally still cannot change copies held elsewhere.
- **What it does NOT guarantee:** it is *tamper-evident*, not tamper-proof; events after the last checkpoint can be lost; trust moves to the external administrator; no native WORM/object lock is claimed.
- **Why not a blockchain:** the same tamper-evidence from a hash chain + external anchor, without consensus cost or complexity; there is no group of mutually distrusting writers to justify it.

### Fábio — infrastructure controls and non-taught products
- TLS on every hop; single public entry; databases/storage/KMS internal only; one identity per service with least privilege; secrets out of Git (scanning in CI).
- Justify products: **OpenBao** (KMS with non-exportable keys and real key deletion, required for crypto-shredding); **Authentik** (open-source OIDC provider, self-hostable); **MinIO** (S3-compatible object store, local); **Supabase** (external, independently administered store for audit checkpoints); **ngrok** (demo access only, sees TLS-terminated metadata but never plaintext files or keys, because those are encrypted in the browser).

### Chloe — client-side controls
- Encryption happens before upload; private keys stored encrypted (PBKDF2-derived key) in the browser; untrusted data (filenames) rendered as text, never as HTML (XSS); decrypted content stays in memory.
- Why: in this design **the browser is the trusted computing base**. If the client is compromised, the cryptography does not help. Write this limit down.

---

## 4. Deliverable (iv) — Validation tests

**Coordinator: Daniel.** Tests are **designed** (procedure + expected result). Executed demo results and screenshots are a bonus marked as such.

Test format: `V-xx | SR tested | threat tried | preconditions | steps | expected result | pass criterion`.

### Daniel — matrix and audit tests
- Requirements-to-tests matrix: every SR has ≥1 test; every threat has ≥1 negative test.
- Audit: modify a record → verification fails at that record; delete the last records → detected against the external checkpoint; pseudonymous user's operations appear under the same pseudonym; checkpoint replace/delete with the uploader identity is refused.

### Alessandra — crypto tests
- Flip one byte of ciphertext → decryption rejected (tag). Change AAD (other file ID) → rejected.
- 3-of-5: shares {1,2} fail; {1,2,3}, {2,4,5}, all 5 succeed; duplicate share rejected; share from another distribution rejected.
- After deletion: KE destroyed in KMS; restoring an old DB/storage backup still cannot decrypt.
- Storage inspection: object contains no readable plaintext; DB contains no filename or DEK in clear.

### Matilde — identity and access tests
- OIDC: wrong `state`/`nonce`, reused code, invalid token → rejected.
- Pseudonymous: expired challenge, reused challenge, signature by another key → rejected; more than 5 failed attempts → challenge consumed.
- Non-owner download/delete → denied and audited. State-changing request without CSRF token → rejected.

### Fábio — infrastructure tests
- Only the public entry point reachable from outside; PostgreSQL/MinIO/KMS not reachable; all traffic TLS; the web service identity cannot destroy KMS keys (only the deletion identity can); CI secret scan blocks a committed secret.

### Chloe — client tests
- Network capture during upload shows no plaintext and no DEK; filename `<script>` shown as text; private key not stored unencrypted.

---

## 5. Deliverable (v) — AI prompts, outputs and critical discussion

**Coordinators: Benedita and Fábio.** The assignment wants proof of **critical** use: prompts, outputs, and human contribution before and after.

- **Fábio and Benedita:** pick the main prompts (not all). For each: context, prompt, summary of output, decision (accepted/changed/rejected), **reason**. Strong examples already exist: Shamir removal reversed; DB index rejected using EXPLAIN evidence; CBC statement corrected in the decisions; R01–R06 review of the consolidated decisions.
- **Matilde, Chloe, Alessandra, Daniel:** critique AI outputs you *received* (requirements, threats, mechanism text, tests). Write what was wrong, missing or overstated and what you changed. Two entries each, minimum. This proves the role split worked (the assignment's second objective: independent, unbiased review).
- **Critical analysis paragraph:** where AI was useful (structure, edge-case tests), where it was wrong (plausible but incorrect code, overstated guarantees, requirements drift into infrastructure), and how the role split reduced bias.

---

## 6. Presentation (Benedita, ≤ 12 slides, ~10 min)

Title/members → AI declaration → roles → (v) → (i) → (ii) requirements → (ii) system and attack model → (iii) → (iv) → changes to chatbot suggestions → critical analysis → "Bem haja pela atenção. Perguntas?". Screenshots instead of a live demo (or as backup). Each member must be able to defend their slide's decisions with the "why not the alternative" answers above.

### 10-minute plan: who speaks, how long, which decision

Ten minutes is short: **one idea per slide, one decision per speaker**, said as "problem → our choice → why not the alternative". Everything else is kept for the questions. Chloe presents in English; the others in Portuguese.

| # | Slide | Speaker | Time | The one decision to defend (say it in ~2 sentences) |
| --- | --- | --- | --- | --- |
| 1 | Title and members | Benedita | 0:15 | — |
| 2 | AI usage declaration | Benedita | 0:30 | Only Benedita and Fábio used AI; tools, models and where it was used. |
| 3 | Roles | Benedita | 0:45 | Roles fixed all semester: spokesperson, 2 AI users, 2 attackers, 2 reviewers, so that the critique was independent of the AI conversations. |
| 4 | (v) AI records | Fábio | 1:00 | How the prompts were recorded and reviewed; one example of a wrong AI output caught by humans (Shamir module removed by AI, restored because R-C requires it). |
| 5 | (i) System | Benedita | 1:00 | **The server never sees plaintext or file keys**: encryption in the browser, keys wrapped per user. Why not server-side encryption: a compromised server/admin would read everything. |
| 6 | (ii) Security requirements | Matilde | 1:00 | The five assignment requirements → SRs; the threshold "superior ou igual" clarified by the professor (why "inferior ou igual" would protect nothing). Two identity models: OIDC and pseudonymous, and why pseudonymity rather than full anonymity (anonymity without traceability fails R-D). |
| 7 | (ii) System and attack model | Daniel + Alessandra | 1:30 | Daniel (0:45): malicious admin edits the audit log → detected by the hash chain + external checkpoint; residual risk. Alessandra (0:45): fewer than k colluding participants learn nothing (Shamir); recovery from backups after deletion is blocked by crypto-shredding. |
| 8 | (iii) Mechanisms | Alessandra | 1:00 | AES-256-GCM rather than CBC (integrity included); RSA wrap + per-file KMS key: two layers for two requirements (confidentiality vs deletion). |
| 9 | (iv) Tests | Daniel | 1:00 | Every SR has a test; show 2: k-1 shares fail / k succeed, and audit tampering detected. Screenshots as evidence. |
| 10 | Changes to chatbot suggestions | Fábio | 0:45 | 2–3 rows of the "rejected/changed" table, each with its reason. |
| 11 | Critical analysis | Chloe (EN) | 1:00 | As an independent reviewer: where AI helped, where it overstated guarantees, what the team corrected, honest limits (pseudonymity is not network anonymity, the log is tamper-evident and not tamper-proof). |
| 12 | Thank you / questions | Benedita | 0:15 | — |
| | **Total** | | **10:00** | |

### Show that the decision was yours

The professor will ask "who decided this, you or the AI?". Each speaker presents their decision in the first person and points to the evidence: **"I proposed / chose / rejected X, because Y. You can see it in Z."** If the evidence does not exist yet, it must be created before the presentation (your row in Deliverable 5 §6, dated).

| Speaker | Decision presented as theirs | Evidence that it was a human decision |
| --- | --- | --- |
| Benedita | Architecture DEC-01 to DEC-07 (client-side encryption, key wrapping, Shamir, crypto-shredding, pseudonymity, hash chain) | Her own documents: `docs/history/architecture/decisoes.docx` → `Decisoes_Consolidadas.docx` → `docs/architecture/DEC*-corrigido.pdf`; she asked the professor about the threshold (reply in the sprint 01 notes, M04). She should also show which AI review points R01–R06 she accepted or rejected. |
| Fábio | Approved/selected OIDC + Authentik, OpenBao, Supabase, sharing policy and upload limits; restored Shamir; rejected the DB index; refused to let AI write Chloe's frontend | Sprint 01 notes, "Confirmed decisions"; Deliverable 5 §5.1 table with reasons |
| Matilde | Limit of 5 failed attempts on the pseudonymous login challenge; sessions with CSRF; retirement of the password/JWT login | Her commits (`fcebedc`, session/CSRF commits, `password-jwt-retirement.md`), written without AI. She must describe in §6 what she received and what she changed. |
| Alessandra | Crypto parameters and the Shamir module; attack analysis | Her commits on `frontend/crypto` ("Added params…", Shamir/collective policy). **The attack analysis does not exist yet:** she must write it (report 2) before presenting it. |
| Daniel | Audit attack scenarios and test matrix | **No evidence yet** (0 commits). He must write his scenarios and tests (reports 2 and 4) and his §6 row; otherwise he cannot claim them. |
| Chloe | Critical analysis of AI outputs | **No evidence yet.** Before presenting she must write her own review (§6 row): at least two AI outputs she received (e.g. the frontend handoff contract, the 4 AI fixes to her code), what was wrong and what she decided. Her slide then quotes *her* findings, not AI text. |

Important: the corrections the AI made to Alessandra's and Chloe's code are **not** their decisions. Do not present them as such.

Rules for the talk:
- **Do not explain the app.** At most one screenshot per slide, as proof.
- **Rehearse with a timer.** Over 10 minutes means cutting words, not slides.
- **Questions:** each member answers for their area using sections 1–4 of this guide. Matilde also covers OIDC/PKCE and sessions; Fábio covers infrastructure and the non-taught products; Chloe covers client-side controls (in English).

---

## Terminology traps (the professor will notice)

| Do not say | Say |
| --- | --- |
| "GCM proves who uploaded" | GCM proves integrity; authorship needs a digital signature |
| "The log is immutable" | The log is tamper-evident; changes are detectable via hash chain and external checkpoints |
| "Users are anonymous" | Users are pseudonymous at application level; network-level anonymity is not provided |
| "Deleted files are erased everywhere" | Deleted files become cryptographically unrecoverable from system-controlled copies; copies a user already decrypted are out of scope |
| "Encryption hides everything" | Content and names are hidden; size, timing, owner and sharing relations remain visible metadata |
| "Shamir is AES-level security" | Shamir is information-theoretically secure for < k shares, if implemented correctly |
| "The app proves the design is secure" | The demo shows the mechanisms work in the tested cases; security is argued in (ii)–(iv) |
