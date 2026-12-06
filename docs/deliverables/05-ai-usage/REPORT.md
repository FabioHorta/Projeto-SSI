# Deliverable 5 — AI Usage Documentation and Critical Analysis

**Project:** Perdeu-se na Cloud — Secure Cloud File Storage with Advanced Sharing  
**Course:** Computer Systems Security, University of Beira Interior, 2026/27  
**Coordinator:** Benedita and Fábio  
**Contributors:** Matilde, Chloe, Alessandra, Daniel (critical review)  
**Version:** 2026-12-06

## Executive summary

**Who used AI and for what.** Under the team rule, only two members interacted with AI directly.

| Member | Tools | Used for |
| --- | --- | --- |
| Benedita | ChatGPT, OpenAI Codex | Architectural decisions DEC-01 to DEC-07, their alternatives and residual risks; owner-only schemas and permission tests |
| Fábio | OpenAI Codex, Claude Code (Claude Opus 5.5) | Infrastructure, integration, tests, diagnostics, CI and documentation, including the write-up of Daniel's audit analysis from his decisions |

The other members did not use AI. They reviewed the outputs they received and recorded what was wrong, missing or overstated (section 6).

**How it was used.** Prompts and summarised responses are kept in dated interaction records (section 4). Each record states what the AI proposed, what was accepted or rejected, and why.

**Where AI helped.** Breadth: turning decisions into interfaces, writing negative tests, checking many failure paths, and keeping five long reports consistent.

**Where AI failed.** It gave plausible but wrong explanations. It made claims stronger than the evidence. It drifted away from the assignment: it once recommended removing the Shamir module, which the team reversed because threshold sharing is required.

**Human control.** In every recorded case the correction came from a test, from reading the code or from the member responsible. The key design decisions were taken by people: the minimum-`k` threshold, no identity escrow, the external audit store administered by Daniel, and isolation of the real KMS shares.

**Open before submission.** Alessandra's review entry and Fábio's confirmation in section 6.

## List of Abbreviations

| Term | Meaning |
| --- | --- |
| AAD | Additional authenticated data: context (file ID, revision, purpose) bound to a ciphertext without being encrypted |
| AES-GCM | AES in Galois/Counter Mode: authenticated encryption giving confidentiality and integrity |
| CSRF | Cross-site request forgery: a foreign page making requests with the user's session |
| DEK | Data encryption key: random AES-256 key generated in the browser for one file |
| ECDSA | Elliptic-curve digital signature algorithm (P-256), used for manifests, approvals, challenges and checkpoints |
| IDOR | Insecure direct object reference: accessing another user's resource by changing its identifier |
| IdP | Identity provider (Authentik), which authenticates institutional users |
| JCS | JSON canonicalisation scheme (RFC 8785): identical bytes for signing in JavaScript and Python |
| KE | Per-file key-encryption key held in OpenBao; destroying it makes the file unrecoverable (crypto-shredding) |
| KMS | Key-management service (OpenBao Transit in this project) |
| MFA | Multi-factor authentication |
| OIDC / PKCE | OpenID Connect login delegated to the identity provider / proof key that binds the login to the browser that started it |
| PBKDF2 | Password-based key derivation function protecting the browser key vault |
| RSA-OAEP | RSA encryption with optimal asymmetric padding, used to wrap a DEK or share for one user |
| S3 / MinIO | Object-storage interface / the self-hosted S3-compatible server that holds the ciphertext |
| SHA-256 | Cryptographic hash function used for integrity digests and the audit chain |
| Shamir (k-of-n) | Secret sharing in which any `k` of `n` shares rebuild the DEK and fewer reveal nothing |
| STRIDE | Threat categories: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege |
| TLS | Transport Layer Security, the protocol behind HTTPS |
| WORM / Object Lock | Write once, read many: storage that refuses changes or deletion during a retention period |
| XSS | Cross-site scripting: injecting script into a page through untrusted text |
| FR / SR / AT / T / M | Functional requirement, security requirement, attack scenario, test and mechanism identifiers used across Deliverables 2–4 |

## 1. Purpose and reporting method

This document describes how AI contributed to the project, the principal instructions and outputs, limitations identified and human review still required. It accompanies the dated interaction records in this directory. It is not a complete automatic chat export and does not include private internal model reasoning or credentials.

Under the team rule, only Benedita and Fábio interacted directly with AI. 

The team previously reset the recording boundary so unrelated initial preparation/language requests would be excluded. Existing implementation records begin on 2026-11-20. The excluded preparation is not reconstructed here and is not presented as contemporaneously recorded. This final consolidation is recorded below because it directly authors the assessed deliverables.

## 2. Human work before and after interaction

Before interaction, the team selected its roles and scenario; Benedita developed architecture/cryptographic decisions, and Fábio supplied implementation scope and approval constraints. Course materials and the professor's threshold clarification were made available by the user, who reported obtaining the relevant authorisation for their use.

During interaction, Fábio repeatedly required explanations of parameters and consequences before implementation, prioritised protection against injection and XSS, chose technologies after discussion and required independent local development environments. These are recorded project directions, not invented human code-review outcomes.

After generation, specialist owners must verify consistency with the assignment, taught material and their actual code, execute appropriate tests and record accepted/rejected outputs with reasons. Several dated records explicitly show this review is pending. This draft preserves those limitations.

## 3. Tools and areas of contribution

| Tool / actor | Contribution | Reporting boundary |
| --- | --- | --- |
| Codex used by Fábio | Infrastructure/adapters/operator tools, integration contracts, tests, diagnostics, CI, documentation and this consolidation | Model/version is not consistently recorded in the original per-session artifacts; do not infer a historical exact model from the current session. |
| Claude Code (Anthropic, Claude Opus 5.5) used by Fábio | Anonymity/traceability analysis, scoped secret-scanning exception, project and assignment gap analysis, read-path performance changes with benchmark, refactor inventory (not applied), removal and later restoration of the Shamir module (the removal was an AI recommendation, reversed because threshold sharing is required), and this declaration correction | [Session record](fabio-interactions/2026-11-27-claude-code-session.md). Prompts verbatim, responses summarised. Not disclosed in earlier drafts; corrected 2026-11-27. |
| ChatGPT (OpenAI) used by Benedita | Architectural design and justification of DEC-01 to DEC-07; comparison of security mechanisms and technological alternatives; identification of ambiguities and residual risks; critical review and consolidation of architectural decisions; assistance with technical documentation and critical analysis | Based on the supplied conversation archive and selected interactions in §4.8. Prompts are professionally reformulated and responses summarised. The exact historical model version is not confirmed. AI suggestions are not evidence of implementation or independent human approval. |
| OpenAI Codex used by Benedita | Implementation of owner-only closed schemas and fail-closed permissions; positive and negative tests; preparation, translation and consolidation of her selected architecture interactions; critical review of the architectural decisions; and editing and reorganisation of her contribution to Deliverable 5 | The implementation scope and test evidence come from the dated Contract-branch record. The documentation work is recorded in the current revision of this report. Generated tests and written analysis do not, by themselves, prove complete integration, experimental validation or independent human approval. |
| OpenAI Codex used by Fábio for Daniel's sections | Writing up Daniel's audit and validation analysis, evidence comparison and preparation of his §6 entry from his decisions | [2026-12-01 contribution record](2026-12-01-daniel-documentation-review.md). Decisions confirmed by Daniel on 2026-12-01. |
| Additional AI review | Focused source reviews of selected changes and reasoning about edge cases | Supplements tests; cannot be described as a human reviewer or a complete security audit. |

AI also helped structure sprint responsibilities and technical choices. The report should disclose this proportionately even though detailed archived records focus on implementation after the agreed reset.

ChatGPT was also used by Benedita to explore and revise the architecture (DEC-01 to DEC-07) and to prepare the current selection and critical discussion. The historical model version is not established by the available records. The selected architecture interactions in §4.8 are retrospective summaries based on the conversation archive supplied by Benedita, distinct from the original implementation records.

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

### 4.8 Benedita — Architectural design and decision review

This section documents the main interactions between Benedita and ChatGPT that influenced DEC-01 to DEC-07. Introductory requests, flow descriptions, diagram reviews and repeated questions were excluded. The eleven entries cover twelve interactions recovered retrospectively from the history supplied by Benedita; the first entry consolidates two related interactions. They include interactions from 19 November 2026, before the implementation records described in §1 began, and are not presented as records written contemporaneously with the implementation.

The prompts use the professional wording prepared for this selection and are not represented as verbatim transcripts of the historical messages. The AI responses are retrospective summaries of interactions present in the exported history, prepared with AI assistance; the original responses remain in the source archive. The critical discussion was prepared separately with AI assistance from the consolidated decisions and sprint notes. Benedita confirmed the selection and the original six architectural dispositions, then re-reviewed the architecture and added the no-escrow disposition R07. Where supplied, dates and original identifiers allow the historical interactions to be located in the private source archive used for this report; no date or identifier was provided for the first consolidated entry.

#### 4.8.1 — Initial scope analysis and deliverable structure

**Prompt (professional wording consolidating two interactions):**

> Com base no enunciado apresentado, quais são os objetivos do projeto “Perdeu-se na Cloud”, que funcionalidades e mecanismos de segurança devem ser considerados e, tendo em conta os cinco entregáveis, como deve ser estruturado o trabalho?

**AI response — summary:** the AI interpreted the proposal as a secure cloud file-storage and sharing system for an intelligence agency. It identified five objectives: encrypted file storage and exchange, cryptographic deletion, collective opening subject to a participant threshold, unified authentication with a traceable identity, and verifiable auditing. It suggested AES-256-GCM, crypto-shredding, Shamir's Secret Sharing, OpenID Connect with Keycloak, cryptographic pseudonyms, and hash-chained logs with digital signatures and external anchoring. Its initial technology proposal was React, FastAPI, PostgreSQL, MinIO and Docker Compose. It also noted the ambiguity of the expression “less than or equal to”. After receiving section 1.3 of the assignment, it distinguished the five deliverables: technical description, requirements and threats, justified security mechanisms, validation plan, and a critical record of AI use. It observed that the supplied text did not explicitly require a functional application.

**Critical discussion and decision impact:** the interaction provided the starting point for delimiting the scope of the work and organising the analysis of the requirements, later identified as R-A to R-E. The technologies mentioned were proposals, not requirements imposed by the assignment or final decisions. The team adopted JavaScript without React and Authentik instead of Keycloak; the interpretation of the Shamir threshold required clarification from the lecturer. The audit proposal was also refined to distinguish tamper detection from absolute immutability. The practical implementation was adopted as a proof of concept and a source of evidence, without replacing the five deliverables. This entry consolidates two real interactions in professional wording; it neither reproduces the assignment in full nor constitutes a verbatim transcript of the AI response.

#### 4.8.2 P006 — Rationale for AES-256-GCM

Date: 2026-11-19 18:57; original ID: `975fae7a-443c-4ac9-b36b-05ad178db37c`

**Prompt (professional wording):**

> Qual é a justificação para escolher AES-256-GCM em vez de outros algoritmos de cifragem?

**AI response — summary:** the AI recommended AES-256-GCM because it combines confidentiality and integrity in one operation, unlike CBC and CTR, which require an additional authentication mechanism. It highlighted support in the Web Crypto API and recognised ChaCha20-Poly1305 as a valid alternative. It proposed an independent key for each file and a random 96-bit nonce, warning that a nonce must never be reused with the same key.

**Critical discussion and decision impact:** AES-GCM addresses content confidentiality and integrity and is compatible with browser-side encryption. Its protection still depends on correct nonce management, and it does not replace signed manifests that bind an operation to an identity. This interaction informed DEC-01.

#### 4.8.3 P015 — Why RSA-OAEP with SHA-256

Date: 2026-11-19 20:19; original ID: `06a4f5e9-9432-48b5-b76c-b9fccc7e095a`

**Prompt (professional wording):**

> Porque foi escolhido RSA-OAEP com SHA-256, em vez de outras alternativas, para proteger as chaves?

**AI response — summary:** the AI proposed RSA-OAEP with SHA-256 to protect the AES key using the recipient's public key. It explained that OAEP introduces randomised encoding and that SHA-256 is used by the scheme's hashing operations, including MGF1, rather than encrypting the key directly. The recommendation was based on its security properties and Web Crypto API compatibility.

**Critical discussion and decision impact:** RSA-OAEP with SHA-256 protects the DEK for a recipient; it does not replace symmetric content encryption. The consolidated architecture uses 3072-bit RSA. The protection and authenticity of public keys remain relevant assumptions in DEC-02.

#### 4.8.4 P029 — Analysis of the “less than or equal to” ambiguity

Date: 2026-11-19 22:37; original ID: `310bddb0-8219-43e9-acc7-9d76b911d41c`

**Prompt (professional wording):**

> O enunciado também solicita mecanismos de partilha de ficheiros nos quais um ficheiro apenas possa ser aberto quando se reunir um número de utilizadores inferior ou igual a um valor predefinido. Porque é que esta formulação é ambígua?

**AI response — summary:** the AI identified a conflict between “less than or equal to”, which expresses a maximum, and the collaboration requirement implied by the assignment. It explained that Shamir's Secret Sharing uses a minimum threshold and distinguished the number of authorised recipients from the number of participants required to open a file. It recommended obtaining clarification from the lecturer rather than assuming the intended meaning.

**Critical discussion and decision impact:** the analysis exposed an incompatibility between Shamir's minimum threshold and the literal assignment wording. The choice should not have been consolidated before lecturer clarification: limiting the number of recipients is not equivalent to requiring a minimum number of collaborators.

#### 4.8.5 P047 — Formal clarification from the lecturer

Date of the AI interaction: 2026-11-20 15:07; original ID: `fab13294-2ac8-4ba9-ae81-3381e109082f`.

**Prompt (professional wording):**

> A intenção é exigir um número mínimo de utilizadores para abrir o ficheiro e, de facto, utilizar Shamir's Secret Sharing para esse efeito. A frase deve ser interpretada no sentido contrário: “superior ou igual a um valor predefinido”. O valor pode ser predefinido pelo sistema ou pelos utilizadores. Esta foi a resposta do docente à ambiguidade identificada.

**AI response — summary:** the AI interpreted the clarification as confirmation of a configurable minimum threshold and the use of Shamir's Secret Sharing. It warned that alternative individual DEK-recovery paths, including a copy wrapped only for the owner, would have to be removed. It also recognised that Shamir does not prevent a participant from retaining a reconstructed key or decrypted file after a legitimate collective opening.

**Critical discussion and decision impact:** the clarification confirmed a minimum threshold and the use of Shamir. The adopted design requires at least `k` valid, distinct shares and must not expose a complete DEK that one user can recover independently. Collective opening cannot prevent a recipient from retaining a key that has already been legitimately reconstructed.

#### 4.8.6 P042 — Deleting key copies from backups

Date: 2026-11-20 10:19; original ID: `9b499f78-7c73-424b-a9ea-fde0d397ab66`

**Prompt (professional wording):**

> Que procedimento deve ser utilizado para eliminar as cópias das chaves presentes nas cópias de segurança do PostgreSQL? Eliminar uma linha da base de dados não garante que os respetivos bytes desapareçam imediatamente do disco. Para sustentar uma afirmação forte de crypto-shredding, a gestão de chaves deve permitir a destruição efetiva, em vez de depender apenas de `DELETE` em SQL. Que solução propões?

**AI response — summary:** the AI explained that a PostgreSQL `DELETE` does not necessarily remove copies from backups and WAL files. It proposed protecting the RSA-wrapped material with an independent per-file deletion key (KE). The guarantee depends on effective KE destruction, the absence of recoverable KE copies, and the prior non-retention of the DEK, the wrapper without the outer protection layer, or the decrypted file.

**Critical discussion and decision impact:** deleting SQL records alone does not establish irrecoverability. An outer layer protected by an independent per-file KE limits recovery from system-controlled backups, provided that the KE is actually destroyed.

#### 4.8.7 P132 — Assessment of OpenBao Transit

Date: 2026-11-21 19:18; original ID: `13613740-bbeb-4694-b804-278113e1acd4`

**Prompt (professional wording):**

> O OpenBao é adequado para este projeto? Porquê?

**AI response — summary:** the AI recommended OpenBao Transit to manage deletion keys instead of building a custom KMS. It proposed a non-exportable KE for each file, distinct permissions for key use and destruction, and deletion and backup-restore tests. It explained that the service removes the outer protection layer without receiving a plaintext DEK or Shamir share. The recommendation remained conditional on validation of KMS behaviour and its backup policy.

**Critical discussion and decision impact:** OpenBao Transit implements a separation between client-side DEK protection and KE management. The decision depends on restricted deletion permissions and the KMS backup policy. The tests suggested in the response were proposals, not executed results.

#### 4.8.8 P045 — Alternatives to Keycloak

Date: 2026-11-20 10:39; original ID: `3623ff69-9b55-480f-82f6-4434ca82cd35`

**Prompt (professional wording):**

> Que alternativas ao Keycloak poderiam implementar a autenticação exigida pelo projeto?

**AI response — summary:** the AI proposed OIDC Authorization Code with PKCE independently of the identity-provider product. It suggested comparing Keycloak and Authentik on integration, security and maintenance in a self-hosted environment and expressed a conditional initial preference for Authentik. It noted that the signature-based pseudonymous mechanism could remain separate and that easier configuration would not by itself demonstrate greater security.

**Critical discussion and decision impact:** unified authentication does not require one specific product. The architecture adopted Authentik with OIDC while keeping a separate pseudonymous identity model. Ease of installation does not demonstrate security superiority over Keycloak.

#### 4.8.9 P121 — Anonymity or pseudonymity

Date: 2026-11-21 18:24; original ID: `e40f4fb8-84e1-487e-873b-58399bcddb75`

**Prompt (professional wording):**

> O enunciado exige anonimato ou pseudonimato e como deve ser interpretada essa distinção?

**AI response — summary:** the AI distinguished the anonymity named in the assignment from the pseudonymity proposed by the architecture. It explained that a persistent digital identity can associate operations with the same actor without directly revealing a civil identity. It recognised this as one possible interpretation of the combined anonymity and traceability requirements, but not necessarily one that satisfies every interpretation of the requirement.

**Critical discussion and decision impact:** pseudonymity can link operations to the same technical identity without necessarily collecting the person's civil identity. It is not network anonymity. The design must state this interpretation explicitly and must not claim that every possible reading of the requirement was confirmed by the lecturer. Benedita confirmed this interpretation and rejected civil-identity escrow, including threshold escrow; the resulting R07 disposition is recorded in §5.1.

#### 4.8.10 P138 — Supabase Storage as an external alternative

Date: 2026-11-21 19:31; original ID: `23cd045a-85ef-47cc-9f22-90b8f245acef`

**Prompt (professional wording):**

> Pretendemos utilizar um bucket externo para os checkpoints de auditoria. O Supabase Storage pode ser considerado?

**AI response — summary:** the AI considered Supabase Storage viable for external checkpoint storage but, based on the documentation consulted at the time, identified the absence of S3 Object Lock and the versioning required by that mechanism. It preferred Amazon S3 with Object Lock for immutable retention. It accepted Supabase as a demonstration alternative with ECDSA signatures, unique object names and restricted permissions, without attributing immutable-storage guarantees to it.

**Critical discussion and decision impact:** the answer distinguished external storage from immutable retention. The group architecture uses Supabase for signed checkpoints, with restricted write credentials and independent administration, instead of the AI's preferred S3 Object Lock alternative. The goal is to detect tampering, not to claim absolute immutability. Administrative independence and the inability of the service credentials to alter or delete checkpoints must be verified. External-service availability and the interval between checkpoints also bound the protection.

#### 4.8.11 P056 — DEC-01 to DEC-07 synthesis and selection criteria

Date: 2026-11-21 00:37; original ID: `225fc65c-5cec-4feb-9519-5b43dd1ee970`

**Prompt (professional wording):**

> Que escolhas tecnológicas e arquiteturais são mais adequadas para o projeto e qual é a justificação para cada uma?

**AI response — summary:** the AI recommended AES-GCM with AAD bound to the file identifier and format version; RSA-OAEP with SHA-256 and 3072-bit keys; and PBKDF2-HMAC-SHA-256 with 600,000 iterations as a reference parameter requiring validation. It reinforced the absence of individual DEK recovery for collective files, limited deletion claims to system-controlled data and backups, and suggested Authentik for OIDC. It proposed pseudonymous traceability, SHA-256 hash chains, ECDSA P-256-signed checkpoints, and Docker-internal network isolation for PostgreSQL and object storage.

**Critical discussion and decision impact:** this review connected the decisions and exposed dependencies among encryption, key management, Shamir thresholds, deletion and auditing. PBKDF2-HMAC-SHA-256 was integrated into local private-key protection because of Web Crypto API compatibility. Database and storage isolation became part of DEC-07. Operational parameters and concrete technologies should only be described as adopted once confirmed by the documentation and the team.

### 4.9 Claude Code validation session (2026-12-01 to 2026-12-04)
<!-- author: Fábio (AI-assisted draft); reviewer: pending -->

**Human prompts:** quoted verbatim in Portuguese in the [session record](fabio-interactions/2026-12-04-claude-code-validation-session.md), for example “okay de resto em relacao ao codigo e provas para meter nos relatorios esta tudo ou metias mais alguma coisa” and “faz isso e depois os devidos testes e coloca tbm para os relatorios como prova”.

**AI response — summary:** integrated Daniel's, Matilde's and Alessandra's branches; wrote live probes and tests for SR-05, SR-07, SR-10, SR-11, SR-15, SR-18 and SR-19, including fault injection that stops the demo KMS or object store during a deletion; recorded the results as Deliverable 4 evidence.

**Where the AI was wrong:** it diagnosed the failing T11 cookie-replay check incorrectly twice before an invalid-cookie control proved the server correct and exposed the real cause (the browser profile held session cookies for two origins). It also committed one fix under a wrong commit message after a shell quoting error.

**What testing found that review alone did not:** two real defects (an OIDC login failing with 503 when a display name was already taken, and an expired collective deletion request blocking the file indefinitely, contrary to DEC4), and a regression in Alessandra's merged branch that passed all 159 unit tests but broke the anonymous login in the browser.

**Human decisions:** Fábio chose that the external checkpoint store be administered by Daniel rather than by a local substitute under Fábio's control, so that one administrator cannot rewrite both the log and its checkpoints. The SR-20 wording that the AI completed in Matilde's table awaits her confirmation.

**Report revision (2026-12-04).** **Human prompt:** “consegues analisar a clareza dos relatorios … acho que nao estao corretamente, estao muito por alto e ainda nao estao completos”, followed by “podes fazer essas alteracoes entao” and a request to make the layout more professional. **AI response — summary:** the AI listed contradictions between Deliverables 1–4 and then edited them: it removed change-log notes from the report bodies, aligned state names with the code, added a STRIDE summary, three threats (AT-17 to AT-19) and two attack trees to Deliverable 2, a parameter table and a collective-opening sequence diagram to Deliverable 3, a per-test status table to Deliverable 4, and conclusions and references to all four. It also restyled the LaTeX class (title page, headings, table headers). **Where the AI was wrong:** the reports it had helped consolidate earlier still said that collective deletion and pseudonymous challenge consumption were unimplemented or undecided. The AI repeated this in its first analysis and corrected it only after reading the routes and the challenge code. **Human decisions:** Fábio asked for the changes and will review them. The open identity-escrow decision in Deliverable 2 was left unchanged because it belongs to the team.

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

<!-- author: Fábio (AI-assisted draft); reviewer: pending -->

The table records the AI suggestions that Fábio rejected or changed during implementation and validation. Benedita's architectural dispositions follow it. The table also supplies the presentation slide on changes to chatbot suggestions.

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
| Root cause of the T11 replay failure: the browser sent its newer cookie (first diagnosis) | Rejected after a control test | An invalid cookie sent the same way returned 401, so the server was right; the real cause was cookies from two origins in one browser profile |
| Delete the test account's shared files to free the upload quota | Rejected | The quota is a working control; fresh synthetic accounts were used instead of altering data behind the application |
| Stand up a local Supabase as the external checkpoint store | Changed | A store administered by the same person as the log cannot show independent custody; Daniel administers the hosted store |
| Treat a merged branch as safe because all 159 unit tests passed | Rejected | The live browser run showed the anonymous login broken; `main.js` was fixed and both login paths were re-run in the browser |

**Architectural decision review — Benedita**

During the consolidation of the architecture, AI was used to identify inconsistencies among the decisions, assess the compatibility of the security mechanisms and analyse potential limitations in the proposed solutions.

The review showed that the cryptographic protection associated with the file deletion key should also cover persisted contributions from participants in a collective opening. This change seeks to maintain consistency between Shamir's Secret Sharing and crypto-shredding, preventing material retained in backups from enabling the recovery of deleted files.

The review also identified that digital signatures on contributions establish their origin and integrity but do not guarantee the mathematical validity of the submitted shares. This limitation was considered when analysing risks associated with malicious participants.

For pseudonymous authentication, the review highlighted the need for atomic consumption of cryptographic challenges, preventing their reuse and reducing risks associated with concurrent requests.

In the audit mechanism, the review clarified that valid digital signatures on checkpoints do not, by themselves, guarantee that the recorded states are current. Verifying sequence progression is therefore an additional responsibility of the audit mechanism.

The review further emphasised the importance of defining uniform, fully specified cryptographic formats to ensure interoperability between the components that generate and verify cryptographic material.

Finally, inconsistencies were identified across different versions of the documentation, particularly in the selected technologies, the descriptions of security mechanisms and references to architectural components.

These observations improved the architectural proposal and exposed aspects requiring further validation. The review demonstrates that AI suggestions must be evaluated critically, considering not only their individual technical correctness but also their compatibility with the other mechanisms and the assignment requirements.

**Benedita's confirmed dispositions (2026-12-05):**

- **R01 — Accepted and incorporated.** Benedita accepted extending the file's outer KE protection to all persisted collective-opening material, including pending contributions. Backup-restoration testing remains necessary before claiming irrecoverability.
- **R02 — Accepted with a design change.** Benedita accepted that a valid signature proves origin and integrity but not the mathematical validity of a Shamir share. The design verifies the contribution's signer, request/distribution context and uniqueness before use; without a verifiable-secret-sharing commitment it does not claim that one share can be proven mathematically correct in isolation. Failed reconstruction or GCM authentication releases no plaintext and permits a new collaboration attempt with other authorised participants while preserving expiry and anti-reuse controls.
- **R03 — Accepted and incorporated.** Benedita accepted atomic challenge consumption after context, signature and expiry validation and before session issuance. The invalid-attempt policy and concurrent-request behaviour still require validation, and Matilde's identity review remains independent.
- **R04 — Accepted with an explicit evidence condition.** Benedita accepted that signed checkpoints alone do not prove monotonic sequence progression. Trusted sequence state, atomic handling and post-restore regression detection remain properties that must be demonstrated.
- **R05 — Accepted and incorporated.** Benedita accepted a single versioned normative contract using canonical JSON (JCS), UTF-8 and unpadded base64url, with authenticated bytes and signature/tag representations defined explicitly. Shared browser–backend test vectors remain required.
- **R06 — Accepted and applied editorially.** Benedita accepted the documentation corrections: reflect Authentik as the selected provider, preserve the lecturer's threshold clarification, distinguish remote HTTPS from the secure-context exception for local development, correct figure/component references and avoid assigning an unsupported date to the lecturer's email.
- **R07 — Identity escrow rejected.** Benedita confirmed persistent pseudonymity with operation-level traceability and rejected civil-identity escrow, including a threshold escrow. Escrow would add a sensitive identity mapping, custodians and new compromise/collusion risks; the report now states that later civil identification is not provided and would require an explicit revision of R-D and DEC-05.

### 5.2 Main prompts selected for this deliverable

Benedita confirmed her selected architecture prompts on 2026-12-03; Fábio's selection is items 1–4 and 7. The assignment asks for the **main** prompts, reported in
proportion to their use, not every interaction. The following records carry the decisions that shaped the system
and are proposed as the main ones; the remaining dated records stay as supporting evidence:

1. Storage adapter and restricted runtime access (2026-11-25): storage and least-privilege foundations.
2. Upload coordination and recovery (2026-11-26): truthful pending and failure states.
3. Backend completion (2026-11-27): OIDC, trusted keys and encrypted persistence.
4. Claude Code session (2026-11-21 to 2026-11-30): anonymity/traceability analysis, assignment gap analysis,
   lifecycle workers, real-service E2E, file deployment, Shamir reversal and repository consolidation.
5. Benedita's owner-only schemas and permissions record.
6. Benedita's ten selected ChatGPT architecture interactions and consolidated architectural review: cryptographic choices, threshold clarification, deletion, identity, external audit and design consolidation.
7. Claude Code validation session (2026-12-01 to 2026-12-04): live security probes, fault injection, two real defects found, and the revision of Deliverables 1–4 (§4.9).

### 5.3 Daniel's decisions on two AI outputs

- **Fábio's Claude Code metadata-read optimisation.** The output separates metadata browsing from large file reads. The benchmark used service doubles and its initial baseline and double required corrections. The owner-service regressions exercise signed metadata integrity and content verification. Daniel accepted the separation with per-release ciphertext verification and clear reporting of late content faults. He rejected definitive production-speed claims from measurements with simulated services. [Original session](fabio-interactions/2026-11-27-claude-code-session.md) · [Regression tests](../../../backend/tests/test_owner_file_service.py).
- **Fábio's Codex audit verifier and checkpoints.** The output adds a verifier and shares the writer's serialiser. The archived runs verify the local chain and detect changes to individual records. That agreement does not establish DEC-06 canonical interoperability, because the prototype hash omits the sequence prefix. Daniel accepted local detection of altered or missing intermediate events and the local signature check. He limited the conclusions to those observations. Complete DEC-06 conformance, external custody and ongoing freshness still require separate evidence. [Original session](fabio-interactions/2026-11-30-demo-ui-completion.md) · [Verifier run](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt).

Daniel confirmed both decisions on 2026-12-01. Fábio's Codex prepared the written rationale from Daniel's analysis. The [interaction record](2026-12-01-daniel-documentation-review.md) links the original outputs and supporting evidence. The confirmation records Daniel's choices after AI-assisted preparation.

### 5.4 Chloe's review of frontend AI outputs 

My first HTTP client (frontend/api/client.js, on the frontend branch) was written before the final server contract was fixed, which created several mismatches with what the backend actually expected. For example, my first code sent a Bearer token in the header instead of using only same-origin session cookies and the X-CSRF-Token header read from GET /auth/session (which is needed to prove that the action really comes from the user's page). In the same way, file uploads did not yet follow the multipart layout built by owner-flow.js, and error handling did not read the format returned by the server ({ code, message, request_id }). During integration, the AI used by Fábio updated frontend/api/client.js to match this server contract, and I reviewed and accepted those changes so that the browser speaks the exact same language as the server.         

When my interface was merged into main, that same AI session also applied four fixes that I reviewed and accepted one by one because they solved real, concrete issues. First, it removed an undeclared variable that made the automatic ESLint check fail, and then it fixed a logic mistake where the threshold check compared the HTML `<input>` element directly instead of reading the value typed inside it (without which checking the minimum number of participants k could not work). It also removed a title shown twice on the page and added the missing link to the CSS stylesheet, without which none of the visual layout showed up.                             

Finally, I reviewed and completed the browser part of section 9 in Deliverable 3 to make sure it accurately describes what the code actually does on the client side: local encryption with the Web Crypto API before any data goes out over the network, saving private keys only in encrypted form in IndexedDB (and clearing them from memory as soon as the user logs out or their session expires), showing outside text only with textContent rather than innerHTML to block XSS attacks, and always sending the X-CSRF-Token header on actions that change data.                    
I, Chloe, confirmed these reviews on 2026-12-04.


### 5.5 Fábio's review of his AI outputs
<!-- author: Fábio (AI-assisted draft); reviewer: pending -->

I was one of the two members allowed to use AI directly, and I used it for most of the infrastructure, backend integration, tests and the consolidation of the reports. I gave the AI tasks and accepted or rejected its results; the AI did not decide anything on its own.

**What I accepted and why.** I accepted the infrastructure and adapter code (MinIO, OpenBao, Authentik, TLS) only after it ran against real disposable services with restricted identities, not just against test doubles. I accepted the deletion state machine because fault injection with OpenBao and MinIO stopped showed that the file stays blocked and is never reported as deleted early. I accepted the live probes because each one checks a concrete negative case (replay, tampering, missing CSRF, oversized upload) and records the HTTP result.

**What I corrected or rejected.** The decisions in §5.1 are mine unless another member is named. The most important were: keeping the real OpenBao unseal shares out of AI-run commands by using an isolated demo instance; not changing the shared Authentik configuration; restoring Alessandra's Shamir module after the AI removed it as "unused"; and having the external checkpoint store administered by Daniel rather than by me, so that one person cannot rewrite both the log and its checkpoints.

**What I learned.** The AI's most dangerous errors were plausible explanations that were wrong: two wrong root causes for the logout replay failure, and reports that kept describing features as unimplemented after they were built. In both cases a control test or reading the code settled it, not a second AI answer. Passing unit tests were also not enough: a merged branch passed 159 tests but broke the pseudonymous login in the browser. From this I kept two rules: every result states the environment it ran in, and nothing is called done until it works end to end.

**Limits of this review.** I reviewed infrastructure, KMS, deletion and evidence; I did not independently review the cryptographic parameters (Alessandra), the authentication code (Matilde) or the frontend (Chloe). Those reviews are theirs to record in section 6.

### 5.6 Matilde's critique of authentication and sharing outputs


**Output 1 — anonymous login and deletion merge.** The AI described the design as “solid” and reported that CI issues were fixed and the E2E suite was “now 26/26.” It also listed missing tests for reused/expired invitations, challenge replay/expiry, wrong signatures and deleting another owner's file; identified client-IP storage as contrary to the anonymity goal; noted missing key IDs in enrolment and a missing challenge rate limit; and called for review of the authentication and deletion modules.

**Critique and changes.** “Solid” and “26/26” overstated the assurance: the listed negative cases were still untested, and the aggregate E2E count did not establish them. The output usefully surfaced a privacy defect (IP retention), an integration omission (key IDs), missing abuse protection (challenge attempt limiting) and the need for peer review. The follow-up output reports that these were addressed: IP collection was removed, key IDs were returned, an attempt limit was added, and CI passed. It still lists authentication/deletion negative tests and independent review as outstanding. I treat those as reported changes, not as evidence that the full scenarios passed.

**Output 2 — participant-bound envelopes and collective approvals.** The AI reported that participant-bound envelopes, removal of IP storage, key IDs, attempt limiting and CI were in place, then identified a defect in the approval route: it forwarded one share while the envelope validator required a complete 1..n set, so participants other than the holder of share 1 could not approve. It reported adding `EnvelopeProtection.protect_one`, switching the route to use it and adding a test. It also said tests for sharing and quorum, and review of the v2 format, remained missing.

**Critique and changes.** The “All good” framing was premature: a central collective-approval path was broken, and the requested sharing/quorum scenarios had not been tested. The concrete defect and narrow regression test were more useful than the broad assurance. The follow-up reports a targeted code fix and test; it does not establish end-to-end sharing or quorum behaviour. I therefore record create-share, below/at-threshold opening, duplicate/expired approval and collective-deletion tests, plus review of the v2 format by the relevant owners, as outstanding rather than treating the merge or CI result as acceptance.

### 5.7 Synthesis
<!-- author: Fábio (AI-assisted draft); reviewer: pending -->

AI was most useful for structure and breadth: turning decisions into interfaces, generating negative-case tests and checking many failure paths quickly. Its typical errors were plausible but wrong conclusions (two incorrect root-cause diagnoses for T11, a module removed as "unused" although the assignment requires it), guarantees stated more strongly than the evidence (local checks presented as external custody) and drift from the assignment towards infrastructure work. In each recorded case the correction came from evidence or from a person with the relevant responsibility: a control test, a live browser run, `EXPLAIN` output, or the owner of the component. The fixed roles helped where they were exercised: reviewers who did not use AI for their own part caught issues the AI user did not, and decisions such as who administers the checkpoint store were taken by people, not by the tool. That benefit depends on every reviewer actually completing their entries in section 6; while rows remain pending, it is only partly demonstrated.

## 6. Human review register

| Review area | Human owner(s) | Decision, corrections and rationale | Status |
| --- | --- | --- | --- |
| Architecture and assignment coverage | Benedita | Documented DEC-01–DEC-07, obtained the threshold clarification from the lecturer, recorded selected ChatGPT interactions and contributed the critical architectural review in §5.1. Re-reviewed Deliverables 1, 2 and 5 against the assignment and accepted decisions; confirmed the running example and diagrams; limited the backup-deletion claim to system-controlled copies; refined R02; confirmed coverage of R-A–R-E; and rejected civil-identity escrow in R07. This confirms her architectural review but does not claim an independent specialist review of every part of reports 2–5. | Reviewed and confirmed by Benedita on 2026-12-05 |
| Infrastructure, KMS, backup and evidence boundaries | Fábio | Accepted infrastructure, KMS and deletion code only after runs against real disposable services and fault injection; rejected handling the real unseal shares, changing the shared IdP configuration, removing the Shamir module and a self-administered checkpoint store (§5.1, §5.5). Backup/restore of crypto-shredding (T10) and independent custody of unseal shares remain unverified. | Draft written with AI assistance; awaiting Fábio's confirmation |
| Cryptography, representation and sharing/deletion | Alessandra | To be recorded with checked parameters/vectors | Pending |
| Authentication, schemas, persistence and API | Matilde | Recorded two AI outputs and their limitations in §5.6: the initial “solid”/26-of-26 assurance omitted outstanding negative tests, and a later “All good” summary preceded discovery of a broken single-share approval path. The follow-up reported removal of IP storage, key-ID and attempt-limit changes, plus a targeted envelope fix and regression test. End-to-end sharing/quorum tests and independent v2-format review remain outstanding; original message dates were not supplied. | Matilde's critique recorded 2026-12-06; implementation claims remain attributed to the AI output |
| Browser UX, key handling and safe rendering | Chloe | Reviewed and accepted the updates made by Fábio's AI session to align frontend/api/client.js with session cookies, X-CSRF-Token, and multipart uploads, as well as the 4 merge fixes (undeclared variable, `<input>` value check for threshold k, duplicate title, and missing CSS link). Checked and completed the browser safeguards in Deliverable 3 (see §5.4). | Confirmed by Chloe on 2026-12-04 |
| Threats, audit, adversarial tests and residual risk | Daniel | Accepted metadata separation with mandatory content checks and late-fault reporting. Rejected definitive production-speed claims based on simulated services. Accepted the local audit findings and rejected treating them as proof of full DEC-06 conformance or independent anchoring. [Two AI-assisted comparisons, with evidence](2026-12-01-daniel-documentation-review.md). | Confirmed by Daniel on 2026-12-01 after AI-assisted preparation |

Entries use explicit **accepted / corrected / rejected** outcomes with reasons, reviewer and date, and keep the original suggestion or a faithful summary alongside the correction. Rows without a human entry stay pending; the table contains no generated endorsements.

### Commits received and changed

| Commit | What it received | What changed | Why |
| --- | --- | --- | --- |
| `fcebedc` | The OIDC Authorization Code flow with PKCE, including validation of `state`, `nonce` and the received tokens. | Added authentication through the identity provider and creation of a local session associated with a pseudonymous internal identifier. | To delegate authentication, reduce credential exposure in the application and associate actions with an internal identity without using the external identity directly. |

## 7. Artifact inventory and remaining submission work

The [Fábio interaction index](fabio-interactions/README.md) links the available implementation records. The [Benedita record](benedita-interactions/2026-11-25-owner-only-schemas-permissions.md) was preserved from the available Contract reference; it is not a merge of her branch or proof that all her AI work is documented. Benedita supplied the retrospective selection of architecture interactions included in §4.8, confirmed the original six architectural dispositions in §5.1 on 2026-12-03 and added R07 after the 2026-12-05 review. This confirmation does not establish that every historical interaction was selected or that every specialist area in reports 2–5 was independently reviewed.

Before submission: compare quotations and summaries with the original conversations; add representative exact response excerpts where useful without dumping unrelated conversation; complete human critical reviews; redact sensitive output; check all links and final PDF readability; and ensure the AI declarations in Deliverables 1–4 and the presentation accurately describe the actual assistance. Exact historical model versions, reviewer names/dates and unrecorded results must remain unknown until supplied.

## Additional AI-assisted hardening, 6 December 2026

At Fabio's request, Codex implemented and tested worker-side owner-deletion proof
verification, stricter audit verification, independently confirmed contact keys,
and a configurable durable audit failed-write contingency with explicit recovery.
It also updated OIDC session-fixation tests and disposable-service restore/outage
checks, and revised these reports/PDFs. The follow-up also implemented dual
Supabase/MinIO checkpoint adapters and publisher/monitor jobs. Seventeen focused
tests and the isolated MinIO WORM scenario passed; the live dual-destination run
with the hosted identities passed later (2026-12-06), so AT-08 and AT-12 passed;
scheduled loop execution with alerting was also demonstrated. The assistant used synthetic accounts and
files. These edits are AI-assisted implementation and documentation, not evidence
of specialist human acceptance. No reviewer endorsement or full acceptance of all
27 attacks is inferred. Later the same day the assistant added two disposable-service
E2E runs (79/79 and 19/19) covering AT-09, AT-15, AT-07, AT-11 and AT-26, and
reclassified AT-07, AT-14 and AT-19 as accepted limits. Independent production audit
publication/monitoring, key custody, device recovery and IdP compromise remain
explicitly limited or pending. Earlier video compositions were unusable;
they do not constitute accepted validation evidence.

## 8. Conclusion

AI was used by two members, Benedita (ChatGPT and Codex, for architecture) and Fábio (Codex and Claude Code, for infrastructure, integration, tests and documentation, including the write-up of Daniel's analysis). It was most useful for breadth: turning decisions into interfaces, writing negative tests and checking many failure paths. Its recurring weaknesses were plausible but wrong explanations, claims stronger than the evidence and drift away from the assignment. In every recorded case the correction came from a test, from reading the code or from the team member responsible for that part, and the main design decisions — the minimum-`k` threshold, the external audit store administered by Daniel, the isolation of the real KMS shares — were taken by people. The human review register (section 6) is the evidence for that claim and must be completed by every member before submission.

## References

- Assignment statement, Computer Systems Security 2026/27, UBI, deliverable (v) on the use of generative AI.
- Interaction records: [Fábio](fabio-interactions/README.md), [Benedita](benedita-interactions/README.md), [Daniel's analysis](2026-12-01-daniel-documentation-review.md).
