# Deliverable 5 — AI Usage Documentation and Critical Analysis

**Project:** Perdeu-se na Cloud  
**AI quality leads:** Benedita and Fábio

**Critical-review roles:** Matilde, Chloe, Alessandra and Daniel
**Version:** 2026-12-01. Daniel's decisions recorded. Other reviews and confirmation of the AI-use rule remain pending.

## 1. Purpose and reporting method

This document describes how AI contributed to the project, the principal instructions and outputs, limitations identified and human review still required. It accompanies the dated interaction records in this directory. It is not a complete automatic chat export and does not include private internal model reasoning or credentials.

The original team rule reserved direct AI interaction to Benedita and Fábio. Daniel reported a later interpretation allowing AI assistance for all members, with Benedita and Fábio responsible for AI-assisted product-quality justification. Group confirmation of the rule applicable to Daniel's contribution remains pending. Daniel's direct use of Codex for drafting, comparing evidence and preparing his critical analysis is recorded below. On 2026-12-01 he confirmed the two decisions in section 6 after AI-assisted preparation. The record establishes his decisions and the scope of the assistance.

The team previously reset the recording boundary so unrelated initial preparation/language requests would be excluded. Existing implementation records begin on 2026-11-20. Do not reconstruct excluded preparation as though it had been recorded contemporaneously. This final consolidation is recorded below because it directly authors the assessed deliverables.

## 2. Human work before and after interaction

Before interaction, the team selected its roles and scenario; Benedita developed architecture/cryptographic decisions, and Fábio supplied implementation scope and approval constraints. Course materials and the professor's threshold clarification were made available by the user, who reported obtaining the relevant authorisation for their use.

During interaction, Fábio repeatedly required explanations of parameters and consequences before implementation, prioritised protection against injection and XSS, chose technologies after discussion and required independent local development environments. These are recorded project directions, not invented human code-review outcomes.

After generation, specialist owners must verify consistency with the assignment, taught material and their actual code, execute appropriate tests and record accepted/rejected outputs with reasons. Several dated records explicitly show this review is pending. This draft preserves those limitations.

## 3. Tools and areas of contribution

| Tool / actor | Contribution | Reporting boundary |
| --- | --- | --- |
| Codex used by Fábio | Infrastructure/adapters/operator tools, integration contracts, tests, diagnostics, CI, documentation and this consolidation | Model/version is not consistently recorded in the original per-session artifacts; do not infer a historical exact model from the current session. |
| Claude Code (Anthropic, Claude Opus 5.5) used by Fábio | Anonymity/traceability analysis, scoped secret-scanning exception, project and assignment gap analysis, read-path performance changes with benchmark, refactor inventory (not applied), removal and later restoration of the Shamir module (the removal was an AI recommendation, reversed because threshold sharing is required), and this declaration correction | [Session record](fabio-interactions/2026-11-27-claude-code-session.md). Prompts verbatim, responses summarised. Not disclosed in earlier drafts; corrected 2026-11-27. |
| OpenAI Codex used by Benedita | Owner-only closed schemas and fail-closed permissions, with tests and a dated record | Scope/evidence comes from the preserved Contract-branch record; no access to her complete private conversation is claimed. |
| OpenAI Codex used by Daniel | Document drafting and editorial review, evidence comparison and preparation of his §6 entry | [2026-12-01 contribution record](2026-12-01-daniel-documentation-review.md). Decisions confirmed by Daniel on 2026-12-01. |
| Additional AI review | Focused source reviews of selected changes and reasoning about edge cases | Supplements tests; cannot be described as a human reviewer or a complete security audit. |

AI also helped structure sprint responsibilities and technical choices. The report should disclose this proportionately even though detailed archived records focus on implementation after the agreed reset.

## 4. Selected prompts, responses and limitations

Quoted prompts below come from the available user conversation or dated records. AI responses are explicitly summaries unless stated otherwise; this document does not fabricate verbatim answers.

### 4.1 Storage adapter

**Human prompt:** the [storage record](fabio-interactions/2026-11-25-storage-adapter.md) identifies Fábio's approval “okay podes” in the context of an explained isolated storage adapter, not an unrestricted authorisation to replace the backend.

**AI response — summary:** generated the storage adapter, isolated tests, an opt-in check and dependency/integration documentation. The adapter uses explicit credentials, UUID-derived object names, bounded payloads, conditional writes and safe failure handling.

**Correction and evidence:** tests exposed unsafe response-close failure handling; it was sanitised. The record reports 14 tests and actual local restricted MinIO checks using synthetic bytes. These do not prove browser AES encryption or end-to-end API authorisation. Human review of integration remains pending in the source record.

### 4.2 Owner-only schemas and permissions

**Benedita prompt — quoted from her record:** “ok entao podes implementar schemas e permissoes de acordo com o que decidimos?”

**AI response — summary:** created closed version-1 Pydantic schemas, strict encodings/bounds and owner-only access policies. Other sharing modes and inactive files are denied in this phase rather than treated as implemented access modes.

**Evidence and limits:** 21 positive/negative tests were recorded. No router, cryptographic verifier, real persistent upload or complete authentication flow was produced by that increment. The [preserved record](benedita-interactions/2026-11-25-owner-only-schemas-permissions.md) names Matilde, Alessandra, Daniel and Fábio review topics as pending.

### 4.3 Upload recovery and truthful state

**Human prompt:** “okay podemos implementar isso”, following explanation of recovery logic with simulated interfaces.

**AI response — summary:** generated an upload coordinator with mandatory interfaces for owner-scoped reservation, canonical fingerprinting, fenced processing, protected wrapper checkpoints, conditional storage and atomic audited activation.

**Corrections:** a test showed that an injected verifier could mutate a payload; post-verification binding checks were added. Another test exposed ambiguous error precedence for changed retries; structurally valid changed input under a known operation now yields 409. See the [dated recovery record](fabio-interactions/2026-11-26-upload-recovery.md).

**Limits:** mock transaction/lock behavior does not prove real database durability or distributed exactly-once execution. Persistent adapters, real cryptography and audit integration remain separate work. The coordinator supports resubmission-based recovery, not an unimplemented autonomous background recovery service.

### 4.4 Code hygiene

**Human prompt:** “verifica a existencia de codigo morto comentarios limpos e organizados com o que faz para que serve e como faz em 1 no maximo 2 linhas organizacao de codigo etc”.

**AI response — summary:** reviewed owned source, shortened comments, clarified interfaces and centralised TLS outcome definitions. It did not remove integration ports or dynamic entry points merely because file-local usage was absent.

**Critical point:** static searches cannot prove code is dead. The [hygiene record](fabio-interactions/2026-11-26-code-hygiene.md) describes AST comparison and test evidence, while preserving this limitation. Later CI removed one unused test import and replaced an assigned lambda mechanically; the historical hygiene record remains an earlier snapshot.

### 4.5 Branch diagnosis and CI

**Human prompts:** “analisa todas as branchs atuais e diz me o que ja implementaram o que falta implementar e o que falar e fazer no proximo sprint”; later, “podes acrescentar e meter mais coisas que aches necessario” authorised additional pipeline checks after explanation.

**AI response — summary:** reviewed available branch heads without merging and identified concrete crypto syntax/encoding/nonce defects and empty implementations. It then added a separate unprivileged CI workflow for quality, tests, advisories and secret scanning, preserving the existing declaration workflow.

**Correction:** an AI source review found that a URL string in a valid one-line JS suite could confuse a preflight comment detector. A failing regression reproduced it and the detector was corrected. See [CI interaction](fabio-interactions/2026-11-27-ci-quality.md) and [evidence](../../../security/CI.md).

**Limits:** code checks cannot prove cryptographic soundness, authorship or the absence of injection. The original crypto branch was not silently fixed. At the recorded validation point, GitHub execution/ruleset enforcement were still pending and missing application crypto tests were explicitly not applicable, not passed.

### 4.6 Authorship of the deliverables

**Human prompt — verbatim:** “Pronto faz os MDS dos entregaveis”.

**Context:** Fábio first asked what the assignment actually required, then requested a gap analysis and the team's responsibilities. He subsequently requested creation of these Markdown deliverables.

**AI response — summary:** consolidated five reports in English, preserving existing primary documents; introduced editorial requirement/attack IDs, diagrams and a planned validation matrix; separated accepted design, historical evidence, missing implementation and pending human review. Added navigation, a preserved Benedita interaction record and an index of available Fábio records.

**Required human contribution:** every coordinator must verify the report against source material, correct assumptions, add exact course citations and contribute an independent critical review. These drafts must not be submitted as human-reviewed final documents without that work.

**Draft checks and correction:** local links, code fences and requirement/scenario references were checked. A focused read-only AI review identified ambiguous wording about forbidden deletion in T17: it was clarified to distinguish prohibited runtime KMS key deletion from permitted scoped S3 cleanup. This review did not execute the proposed scenarios and is not human acceptance.

### 4.7 Claude Code session (2026-11-21 to 2026-11-27)

**Human prompts:** quoted verbatim in the [session record](fabio-interactions/2026-11-27-claude-code-session.md), including “podes fazer” approving the performance plan and the request to correct this declaration and remove the Shamir module (later reversed).

**AI response — summary:** explained pseudonymity as the assignment's “anonimato… sem prejuízo… rastreabilidade”; added an exact path-and-value gitleaks exception instead of bypassing the hook; implemented and measured two read-path changes (metadata reads no longer fetch ciphertext; paginated listing) and rejected a proposed index on `EXPLAIN` evidence; concluded that the assignment assesses design documents rather than a working implementation and recommended freezing implementation.

**Corrections and limits:** the AI's own initial test baseline and benchmark double were wrong and were corrected; measurements use in-memory MinIO/OpenBao doubles. The metadata-read change is a security trade-off. Daniel confirmed his decision on 2026-12-01. Alessandra's confirmation remains pending. These AI outputs were not independently human-reviewed at the time of recording.

**Later in the same session:** the AI merged Chloe's frontend update and fixed four defects in it; wrote a real-service end-to-end test that exposed a privilege bug in its own deletion code; diagnosed a red CI run caused by merge-conflict markers committed during a manual merge; and built an isolated file deployment. It also lost the unseal key of its first demo OpenBao instance through a wrong response field and had to recreate it. Fábio chose the isolated deployment over using the project OpenBao and deferred the Authentik staging client; these choices are listed for the human review register.

## 5. Critical analysis of AI contribution

**Later implementation record, 2026-11-27:** Fabio explicitly delegated the remaining backend implementation. Codex added OIDC, trusted key versions, encrypted persistence and file-service assembly; it also corrected defects exposed by negative tests and focused AI reviews. The [detailed prompt/response record](fabio-interactions/2026-11-27-backend-completion.md) and [validation](../../reviews/BACKEND-COMPLETION-VALIDATION-2026-11-27.md) distinguish real disposable PostgreSQL/image results from provider/service doubles. This contribution belongs to Fabio's declared AI usage; it must not be described as Matilde independently writing or reviewing the generated source. Human specialist review remains pending.

AI made it faster to structure interfaces, generate negative-case tests and connect infrastructure decisions with failure scenarios. The concrete fixes above illustrate the value of testing and review beyond accepting a plausible first answer. These benefits are observed in the available artifacts, not a claim of measured time savings.

There are material limitations:

- **Plausible but incorrect code:** syntax, encodings, constants and transaction reasoning require executable checks and specialist review. The crypto branch findings do not establish how that code was authored; no AI-authorship accusation is justified.
- **False confidence from isolated tests:** simulated repositories and fixtures test a bounded model, not real concurrency, deployment or cross-language crypto. Scope must accompany every result.
- **Requirements drift:** extensive deployment/CI work can distract from the assignment's five documents. The initial team message selected the demo as additional evidence; AI assistance should have kept that priority more visible.
- **Terminology overstatement:** encryption does not automatically hide metadata; GCM is not an uploader signature; a hash chain is not absolute immutability; pseudonymity is not network anonymity; object deletion is not unconditional erasure.
- **Source inconsistency:** old callback paths, provider-candidate wording and challenge-consumption descriptions can persist in historical notes. Later confirmed choices supersede history; unresolved contradictions must be flagged, not silently resolved by the assistant.
- **Course alignment:** technical plausibility does not demonstrate that a mechanism was taught. Exact lecture/lab citations remain a human verification task; product choices require their own rationale.
- **Secret exposure:** prompts, tool output and screenshots must be checked for credentials. Repository scanning cannot detect material never included in its scan scope.

The professor's clarification of the reversed threshold condition is an example of necessary human/instructor intervention. The group must require at least k valid participants and preserve the clarification as a source, instead of presenting the original inequality as a workable Shamir policy.

### 5.1 AI suggestions the team rejected or changed

*Draft prepared with AI assistance (Claude Code) from the session record. Fábio must confirm each decision and
its reason; the other members add their own entries. This table feeds the presentation slide on changes to chatbot
suggestions.*

| AI suggestion | Human decision | Reason |
| --- | --- | --- |
| Complete a full refactor of the codebase ("untangle") | Stopped after the inventory | The assignment assesses design documents; the refactor would not change the grade |
| Add a composite database index for the file list | Rejected | `EXPLAIN ANALYZE` showed 0.2–0.3 ms with the existing index |
| Remove the custom Shamir module as unused code | Reversed after removal | Threshold sharing is required and the module is Alessandra's work; "unused" was not a sufficient reason |
| Create the deletion workload using the project OpenBao | Changed | An isolated demo OpenBao was used instead, so the real unseal shares were not handled |
| Create the OIDC staging client by changing the shared Authentik configuration | Changed | A separately named client was created, so the working login demo was not altered |
| The AI implements the browser frontend | Rejected | The frontend is Chloe's responsibility; the AI provided a contract review and integration guidance |
| Merge `.env.auth` into `.env` | Rejected | Kept separate so each process receives only the secrets it needs |
| Let the metadata route skip reading the ciphertext | Daniel accepted with conditions on 2026-12-01. Alessandra's confirmation is pending. | Avoid full reads on metadata queries. Authorise both routes, validate every content release and report late faults at opening. |
| Commit archived worktrees with the secret-scanning hook disabled | Blocked by the tool's safety check; redone with the hook enabled | Secret scanning must not be bypassed |

### 5.2 Main prompts selected for this deliverable

*Proposal, to be confirmed by Fábio and Benedita.* The assignment asks for the **main** prompts, reported in
proportion to their use, not every interaction. The following records carry the decisions that shaped the system
and are proposed as the main ones; the remaining dated records stay as supporting evidence:

1. Storage adapter and restricted runtime access (2026-11-25): storage and least-privilege foundations.
2. Upload coordination and recovery (2026-11-26): truthful pending and failure states.
3. Backend completion (2026-11-27): OIDC, trusted keys and encrypted persistence.
4. Claude Code session (2026-11-21 to 2026-11-30): anonymity/traceability analysis, assignment gap analysis,
   lifecycle workers, real-service E2E, file deployment, Shamir reversal and repository consolidation.
5. Benedita's owner-only schemas and permissions record.

### 5.3 Daniel's decisions on two AI outputs

- **Fábio's Claude Code metadata-read optimisation.** The output separates metadata browsing from large file reads. The benchmark used service doubles and its initial baseline and double required corrections. The owner-service regressions exercise signed metadata integrity and content verification. Daniel accepted the separation with per-release ciphertext verification and clear reporting of late content faults. He rejected definitive production-speed claims from measurements with simulated services. [Original session](fabio-interactions/2026-11-27-claude-code-session.md) · [Regression tests](../../../backend/tests/test_owner_file_service.py).
- **Fábio's Codex audit verifier and checkpoints.** The output adds a verifier and shares the writer's serialiser. The archived runs verify the local chain and detect changes to individual records. That agreement does not establish DEC-06 canonical interoperability, because the prototype hash omits the sequence prefix. Daniel accepted local detection of altered or missing intermediate events and the local signature check. He limited the conclusions to those observations. Complete DEC-06 conformance, external custody and ongoing freshness still require separate evidence. [Original session](fabio-interactions/2026-11-30-demo-ui-completion.md) · [Verifier run](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt).

Daniel confirmed both decisions on 2026-12-01. Codex assisted the technical comparison and preparation of the written rationale. The [interaction record](2026-12-01-daniel-documentation-review.md) links the original outputs and supporting evidence. The confirmation records Daniel's choices after AI-assisted preparation.

## 6. Human review register

| Review area | Human owner(s) | Decision, corrections and rationale | Status |
| --- | --- | --- | --- |
| Architecture and assignment coverage | Benedita | To be recorded after reading reports 1–5 | Pending |
| Infrastructure, KMS, backup and evidence boundaries | Fábio | To be recorded; authorising execution alone is not a review result | Pending |
| Cryptography, representation and sharing/deletion | Alessandra | To be recorded with checked parameters/vectors | Pending |
| Authentication, schemas, persistence and API | Matilde | To be recorded against actual branch/commit | Pending |
| Browser UX, key handling and safe rendering | Chloe | To be recorded against actual caller flows | Pending |
| Threats, audit, adversarial tests and residual risk | Daniel | Accepted metadata separation with mandatory content checks and late-fault reporting. Rejected definitive production-speed claims based on simulated services. Accepted the local audit findings and rejected treating them as proof of full DEC-06 conformance or independent anchoring. [Two AI-assisted comparisons, with evidence](2026-12-01-daniel-documentation-review.md). | Confirmed by Daniel on 2026-12-01 after AI-assisted preparation |

Use explicit **accepted / corrected / rejected**, reasons, reviewer and date. Preserve the original suggestion or a faithful summary alongside the correction. Do not fill this table with generated endorsements.

### Commits received and changed

| Commit | What it received | What changed | Why |
| --- | --- | --- | --- |
| `fcebedc` | The OIDC Authorization Code flow with PKCE, including validation of `state`, `nonce` and the received tokens. | Added authentication through the identity provider and creation of a local session associated with a pseudonymous internal identifier. | To delegate authentication, reduce credential exposure in the application and associate actions with an internal identity without using the external identity directly. |

## 7. Artifact inventory and remaining submission work

The [Fábio interaction index](fabio-interactions/README.md) links the available implementation records. The [Benedita record](benedita-interactions/2026-11-25-owner-only-schemas-permissions.md) was preserved from the available Contract reference; it is not a merge of her branch or proof that all her AI work is documented. Ask Benedita to validate completeness and add any missing relevant interactions herself.

Before submission: compare quotations and summaries with the original conversations; add representative exact response excerpts where useful without dumping unrelated conversation; complete human critical reviews; redact sensitive output; check all links and final PDF readability; and ensure the AI declarations in Deliverables 1–4 and the presentation accurately describe the actual assistance. Exact historical model versions, reviewer names/dates and unrecorded results must remain unknown until supplied.
