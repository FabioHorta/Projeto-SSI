# Perdeu-se na Cloud — Final task division (deliverables)

Date: 2026-11-30. The code part stays with Fábio. Everyone else focuses **only on the deliverables**. Use the guide [REPORT-GUIDE-EN.pdf](REPORT-GUIDE-EN.pdf) (Portuguese: [REPORT-GUIDE-PT.pdf](REPORT-GUIDE-PT.pdf)) for the why, the how and the rejected alternatives.

## Work order

| Step | What | Why |
| --- | --- | --- |
| 1 | **(ii) Requirements and threats** | It is the base: the SR-xx defined here are what (iii) and (iv) must cover |
| 2 | (i) Technical description and (v) AI, in parallel | They do not depend on the IDs |
| 3 | (iii) Mechanisms and (iv) Tests | They use Matilde's SR-xx |
| 4 | Slides and timed rehearsal | 12 slides, 10 minutes |

## Tasks per person

### Matilde — coordinator of (ii)
- [ ] **(ii)** Finalise the FR and SR list, each with the assignment sentence it comes from. **First delivery to the group.**
- [ ] **(iii)** Identity mechanisms: OIDC + PKCE, sessions/CSRF, pseudonymous login.
- [ ] **(iv)** Identity and access tests.
- [ ] **(v)** Own row in table §6, describing commit `fcebedc` (what she received, what she changed and why).

### Daniel — coordinator of (iv)
- [ ] **(ii)** Threat model (assets, adversaries) and 3–5 attack scenarios on audit and identity.
- [ ] **(iii)** Audit section, including what it does **not** guarantee.
- [ ] **(iv)** Matrix where every SR has a test, plus the audit tests.
- [ ] **(v)** Own row in table §6.
- **He has the most missing work and is the biggest risk to the group's grade.**

### Alessandra — coordinator of (iii)
- [ ] **(iii)** Table requirement → mechanism → rejected alternative → lecture where it was taught.
- [ ] **(ii)** Cryptographic attacks: forged Shamir shares, nonce reuse, backups after deletion, metadata leakage.
- [ ] **(iv)** Crypto tests: k-1 shares fail and k succeed, tampering rejected.
- [ ] **(i)** Upload, download, sharing and deletion flows.
- [ ] **(v)** Own row in table §6.

### Benedita — coordinator of (i) and spokesperson
- [ ] **(i)** Overview, actors, architecture and trust boundaries.
- [ ] **(v)** Her prompts, and what she did with each AI review point R01–R06.
- [ ] **Presentation:** 12 slides and timed rehearsal.
- [ ] **(v)** Own row in table §6.

### Chloe — reviewer (presents in English)
- [ ] **(i)** User view, with demo screenshots and captions.
- [ ] **(iii)** Client-side controls. **(iv)** Browser tests.
- [ ] **(v)** **Write your own critical review** of at least 2 AI outputs you received (e.g. the frontend handoff contract and the 4 AI fixes to your code): what was wrong and what you decided. This is the basis of your critical analysis slide.
- [ ] **(v)** Own row in table §6.

### Fábio — code and evidence
- [ ] Make the demo stable and take the screenshots that prove each requirement (with a caption naming the SR they demonstrate).
- [ ] **(i)/(iii)** Infrastructure and justification of the non-taught products (OpenBao, Authentik, MinIO, Supabase, ngrok).
- [ ] **(iv)** Infrastructure tests and real results (only those actually run, with date).
- [ ] **(v)** Confirm table §5.1 with reasons; select the main prompts.
- [ ] Attach the professor's email with its date; update the README.

## Rules for everyone

1. Each member writes their part **without using AI**, except Benedita and Fábio (role rule from the assignment).
2. Use Matilde's IDs (SR-xx) in every report.
3. For each decision: what it is, why, rejected alternative and what it does **not** guarantee.
4. Each member presents their decision in the first person and points to the evidence ("I chose X because Y; it is in Z").
5. Table §6 of Deliverable 5 must have no *Pending* rows.
