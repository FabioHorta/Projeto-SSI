# Sprint 01 meeting notes

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-21. Status: meeting in progress.

These notes record sprint discussion shared in this conversation from the start of this record onward. They are a structured summary, not a verbatim transcript of the meeting. Earlier planning items are not automatically treated as accepted decisions. Notes are maintained in English for the whole team.

## Meeting context

- Fábio confirmed that the team is now in the sprint meeting.
- Benedita's consolidated architecture document is available: [Decisoes_Consolidadas.docx](../architecture/Decisoes_Consolidadas.docx).
- Planning reference: [team Sprint 01 proposal](../planning/TEAM-SPRINT-01.md).
- Attendance, individual capacity and next meeting date have not yet been reported in this conversation. Task allocation and authentication choices are recorded below.

## Discussion log

| ID | Topic | Reported discussion | Status |
| --- | --- | --- | --- |
| M01 | Sprint record and architecture input | Fábio requested ongoing Markdown notes and identified Benedita's consolidated document as the current input. | Recording started; architectural approval not yet reported. |
| M02 | Consolidated architecture review | Fábio requested analysis of Benedita's consolidated decisions. Codex reviewed paragraphs, tables and proposed contracts; findings below are review suggestions, not accepted team decisions or runtime test results. | Review available for discussion. |
| M03 | Backend/frontend workload | Fábio stated that asking Matilde and Chloe to implement the whole backend and frontend alone is too much work. | Concern reported by Fábio; redistribution proposal pending team acceptance. |
| M04 | Professor's threshold clarification | Fábio supplied a screenshot of the professor's reply to Benedita: opening requires a minimum number of users, the wording should be “superior ou igual”, and Shamir is suggested. The threshold may be predefined by the system or by users, at the team's discretion. | Requirement interpretation confirmed by supplied correspondence; email date not visible. |
| M05 | File-level coding allocation | Fábio requested frontend/backend tables and balanced coding work for all members. A [proposed file map](../planning/CODE-RESPONSIBILITIES.md) separates browser code, server/tooling code and tests, with phase/dependency notes. | Proposed only; capacity, existing work, schema/migration scope and effort estimates need team agreement. Equal file counts do not demonstrate equal effort. |
| M06 | Updated branches and concrete ownership | Fábio requested exact tasks for all members after updates. [The current allocation](../planning/TEAM-TASK-ALLOCATION.md) reviews backend `73836f9`, frontend `993afa5` and main `4b77be4`, preserves existing app/auth/DB code, and defines specialist handovers and editing boundaries. | Updated allocation requested by Fábio; individual capacity/acceptance and the temporary password/JWT versus consolidated authentication decision remain pending. Earlier hypothetical filenames are superseded. |

## Confirmed decisions

### Remaining technical baseline accepted

Fábio explicitly accepted all six explained groups ("its all okay now write this in sprint details") and requested member objectives for the next sprint. [Accepted technical details](../../architecture/DECISIONS.md) now record retry/idempotency, exact message representation, session timing, deployment/key lifecycle, Supabase configuration and sprint delivery criteria, including their purposes and limitations. Approval is explicit, not inferred from absence of disagreement.

The [objectives by next sprint review](../planning/OBJECTIVES-BY-NEXT-SPRINT.md) define the outputs, dependencies, acceptance evidence and reviewers for all six members. Exact review/checkpoint dates, individual capacity, service releases, account access, spending limits and feasible KMS backup guarantees still need factual confirmation. New deployment configurations must still receive the agreed parameter review. No code, infrastructure or cloud resources were changed by documenting this approval.

### Owner-only upload field limits approved

Fábio approved the following prototype bounds, following the rationale for the total request ceiling. They apply to this owner-only envelope, not automatically to collective sharing.

| Part | Approved maximum | Interpretation |
| --- | --- | --- |
| `content` | 10 MiB + 16 bytes (10,485,776 bytes) | Binary file ciphertext with the 128-bit AES-GCM tag appended. |
| `encrypted_metadata` | 16 KiB (16,384 bytes) | Entire transmitted encrypted filename/MIME envelope, including encoding and nonce. |
| `manifest` | 32 KiB (32,768 bytes) | Transmitted JSON manifest for the owner-only flow. |
| `signature` | 86 ASCII characters | Unpadded base64url encoding of exactly 64 raw ECDSA P-256 r||s bytes. |
| `wrapped_key` | 512 ASCII characters | Unpadded base64url encoding of exactly 384 RSA-3072 ciphertext bytes. |

Require exactly one occurrence of each of the five named parts. Reject unknown and duplicate parts. Validate decoded lengths, encoding and schemas as well as maximum sizes. Enforce the approved 12 MiB total request limit during receipt, before buffering an oversized body; per-part limits also need enforcement in the receiving/parsing path. Limit multipart headers/boundary/parser resources during implementation review; do not trust Content-Length alone. Original plaintext-size enforcement remains a client-side check, not a server-verifiable claim.

Collective sharing requires separately reviewed envelope limits. No parser or endpoint implementation has been added. Upload retry/idempotency behaviour is the next proposal, not yet approved.

### Owner-only encrypted upload structure approved

Fábio approved the preceding payload/limit proposal after clarification that these are prototype implementation choices, not values prescribed by the course notes. Approval does not establish runtime validation or authorise unspecified implementation details.

| Parameter | Approved choice / purpose |
| --- | --- |
| Endpoint | POST `/files` creates the encrypted file record. |
| Encoding | `multipart/form-data`: binary ciphertext alongside structured JSON fields. |
| Original file limit | 10 MiB (10,485,760 bytes), enforced in the client before encryption and subject to browser testing. With browser-side encryption the server cannot independently prove the original plaintext size; it enforces the received-body limit. |
| Total request limit | 12 MiB (12,582,912 bytes), including multipart overhead and all fields; enforced server-side. Per-field bounds remain to be specified. |
| Identifier / revision | Client-generated UUID before encryption; initial revision 1. IDs/revisions must match the signed/authenticated context and server uniqueness checks. |
| Sharing mode | `owner_only` for this first integration; approved direct/threshold requirements remain later phases. |
| `content` | Binary AES-GCM ciphertext with its authentication tag appended. |
| `encrypted_metadata` | Encrypted original filename and MIME with a separate nonce. Exact JSON encoding and metadata tag placement remain to be specified consistently. |
| `manifest` | Format version, file ID, revision, owner, algorithm parameters, hashes and signing-key identifier. Exact canonical bytes/schema remain pending. |
| `signature` | Signature over the agreed canonical manifest bytes, excluding the signature field itself. |
| `wrapped_key` | DEK already protected using the owner's authenticated RSA public key; backend applies the approved KE layer before persistence. Never accept a plaintext file key as a substitute. |
| Ownership | Derive the owner from the authenticated session and reject mismatching submitted identities. Do not trust a client-supplied owner field for authorisation. |
| Success | 201 Created only after storage, metadata, required durable audit and activation succeed. No success for partial or uncertain effects. |
| Errors | 413 for oversized requests; 422 for invalid fields/formats. Shared error body: stable `code`, safe `message` and server-generated `request_id`, without credentials or cryptographic secrets. Other error codes remain to be specified. |

Outstanding before implementation: exact field schemas, per-field bounds, canonicalisation, metadata encoding/tag placement, digest coverage, idempotency/retry and pending-operation responses. This approval does not settle cookie lifetimes, deployment parameters or backups. Backend owners must validate signatures against registered trusted keys and align the envelope contract with Alessandra and Chloe. No application code changed.

Rationale for the 12 MiB request ceiling: the 10 MiB limit concerns the original file, while the whole request also carries encrypted metadata, manifest/signature, wrapped key material and multipart headers/boundaries. The additional 2 MiB is a conservative prototype allowance, not measured cryptographic overhead, a course-prescribed value or a requirement of AES-GCM. With the approved 128-bit tag appended, the file ciphertext adds 16 bytes; the nonce is carried separately. The server must also bound individual fields and multipart counts rather than allowing the remaining space to be arbitrary metadata. Measure representative maximum-size requests and tighten the ceiling if appropriate; the independent server body limit must remain authoritative because plaintext size is not directly visible to it.

### First demonstration interface direction approved

Fábio approved the proposed direction: institutional OIDC with server-managed Secure/HttpOnly session cookies, CSRF protection for state-changing requests, and the frontend/API under one public origin. Proposed interface names accepted for specification: GET `/auth/oidc/login`, GET `/auth/oidc/callback`, GET `/auth/me`, POST `/auth/logout`, POST `/files`, GET `/files`, GET `/files/{id}`, and GET `/files/{id}/content`. Update on 2026-11-25: Fabio confirmed `GET /auth/callback`, superseding only the earlier callback path. The complete redirect URI still requires the approved application HTTPS origin; provider registration/backend implementation remain separate tasks.

Upload material is limited to ciphertext, encrypted metadata, signed manifest and protected key material; no plaintext file keys or original content. Error responses must follow one safe shared structure. Matilde owns auth/session interfaces; Fábio owns file interfaces using Benedita's policies; Chloe integrates calls and Alessandra's client cryptography. Existing code must be adapted through coordinated review; these endpoints/session mechanisms are not all implemented.

Exact payloads, upload limits, cookie lifetime/SameSite/CSRF details, canonical encodings and provisioning parameters remain pending separate review. Approval of the interface direction does not authorise an unreviewed implementation.

### External audit checkpoint destination selected

Fábio selected Supabase Storage for the prototype's external signed audit checkpoints, following discussion of its access-control limits. This does not replace local PostgreSQL/MinIO, Authentik or the selected OpenBao KMS.

| Item | Recorded design |
| --- | --- |
| Destination | Private bucket in a separately administered external Supabase project, for signed checkpoints only. |
| Administration | Dani is the designated administrator under the proposed audit responsibility; account ownership and access still need to be confirmed with Dani. |
| Application access | Dedicated restricted uploader identity with INSERT-only access to its checkpoint scope. Do not place project administrator, secret or service-role credentials on Fábio's application server; those privileged credentials can bypass RLS. |
| Reading | An authorised verifier obtains retained checkpoint objects directly from Supabase using independent read access, not through the application backend. |
| Integrity | Verify signatures, chain ID and sequence against trusted references. Prevent duplicate/replacement uploads through tested policies; RLS alone is not proof of physical immutability or completeness. |
| Guarantee | Protection against modification/deletion through the application's restricted credentials, while trusting the independently controlled Supabase administrator. Native WORM/Object Lock retention has not been established for this design and must not be claimed. |
| Next configuration review | Project/account ownership, region, bucket name, uploader authentication compatible with the chosen setup, exact RLS policies, duplicate handling, verifier access, retention, quotas/costs and failure behaviour. Explain and approve these before provisioning. |

Required validation: upload a synthetic signed checkpoint; reject uploader UPDATE/DELETE and replacement of an existing object; reject unauthorised reads; independently retrieve and verify it; test wrong signatures, missing checkpoints and unavailable external storage. The verifier must detect/report missing or stale references rather than treating absence as a clean audit result. Administrative deletion remains a declared trust limit.

No Supabase project, bucket, identity, policy or network connection was created. Product selection does not establish successful deployment or satisfy immutable-auditing requirements by itself.

References: [Supabase Storage access control](https://supabase.com/docs/guides/storage/security/access-control), [Supabase API key privileges](https://supabase.com/docs/guides/getting-started/api-keys).

### Prototype KMS approved

Fábio approved OpenBao Transit as the prototype KMS with the following design constraints. This is product/design approval, not installation authorisation or evidence of cryptographic deletion.

| Item | Approved constraint |
| --- | --- |
| Key scope | One logical deletion key (KE) per file, isolated from other files. |
| Protected material | Transit protects RSA-wrapped DEKs or shares; it must not receive plaintext file DEKs or Shamir shares. |
| Export settings | Keep `exportable=false` and `allow_plaintext_backup=false`. These settings do not remove recoverable storage snapshots or backups. |
| Privileges | Normal application access cannot change key configuration or destroy keys. A separately authorised deletion component acts only after policy/quorum validation. |
| Destruction | Use permanent key deletion, not recoverable soft deletion. Enable `deletion_allowed` through controlled administrative configuration; exact ACLs and provisioning require review. |
| Guarantee | Claim cryptographic deletion only within the tested backup/restore policy and system-controlled materials. Previously retained client keys/plaintext remain outside the guarantee. |

Responsibilities: Fábio handles deployment/connectivity; Alessandra validates key semantics; Benedita defines authorisation/workflow; Dani tests destruction, failures and recovery. The exact OpenBao version/image, persistence, initialisation/unsealing, credentials, network/TLS settings, ACLs and backup retention remain to be proposed and reviewed before installation. No KMS service or key has been created by recording this decision.

Reference: [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/). The next architecture decision is the independent audit-checkpoint destination and its administrator.

### Sharing policy approved

Fábio approved the proposed sharing rules during this meeting. These are accepted policy choices, not implemented or tested cryptographic features.

| Item | Approved rule |
| --- | --- |
| Individual/direct sharing | Each authorised recipient can recover the file key and open the file independently. |
| Collective sharing | The owner chooses n distinct participants and a minimum threshold k per file, with 2 <= k <= n. |
| Owner participation | The owner is included among the n participants. |
| Prototype participant limit | At most 10 participants per collective file; an initial operational limit subject to testing, not a mathematical limit of Shamir. |
| No threshold bypass | Collective files must not have an alternative complete-key recovery path that allows one person to bypass the threshold. This does not prevent an uploader or prior recipient retaining a key/plaintext already known to them. |
| Collective deletion | Requires the owner's approval plus k-1 other distinct participants. This is an application policy; Shamir does not itself enforce deletion authorisation. |

Implementation ownership follows the accepted allocation: Alessandra provides the cryptographic module; Benedita provides policy/workflow definitions and components; Matilde coordinates identity/schema integration; Chloe integrates browser calls; Fábio supplies storage/KMS integration; Dani validates denial, threshold and deletion cases. Library, exact message formats, collaboration expiry/retry, KMS choice and implementation parameters still require review before dependent code is changed.

### Authentication design and rollout approved

Fábio selected Option B and then approved recording Authentik and the recommended order after clarification that FastAPI is the backend framework, not the identity provider.

| Decision | Accepted direction | Responsibility |
| --- | --- | --- |
| Institutional authentication | OpenID Connect Authorization Code with PKCE, using Authentik as identity provider and FastAPI as the application backend | Fábio prepares deployment; Matilde implements backend integration; Chloe connects the login interface. |
| Pseudonymous authentication | Invitation-controlled registration and ECDSA challenge-response, following the consolidated architecture | Matilde implements registration/challenges/session handling; Alessandra supplies browser key/signature functions; Chloe integrates the UI. |
| Implementation order | Institutional OIDC first, then pseudonymous ECDSA | Coordinate the integration checkpoint across the three components. |
| Parallel work | Prepare browser key generation/protection and signing interfaces while OIDC is developed | Alessandra, with Chloe/Matilde agreeing formats and calls. |
| Existing password/JWT prototype | It is not the selected final login design and must not remain an undocumented alternative login path | Matilde proposes the explicit retirement/test-only isolation plan for review before integration. No removal has been performed. |

This approves the design/provider/order, not an unreviewed Docker configuration or automatic installation. Authentik version, deployment parameters, issuer/redirect URLs, session settings, secrets and retirement details must be explained and reviewed before implementation. No service was installed or application code changed by recording these decisions.

### Coding allocation accepted

Fábio reported "Pronto tudo aceite" after reviewing the branch-informed allocation. The responsibilities and handover boundaries in [TEAM-TASK-ALLOCATION.md](../planning/TEAM-TASK-ALLOCATION.md) are recorded as accepted according to his report. The subsequent authentication choice is recorded above; exact implementation parameters remain subject to review.

### Requirement clarification confirmed by the professor

The original assignment's “inferior ou igual” wording is intentionally reversed. The professor's supplied reply confirms a minimum threshold: with r distinct valid shares and threshold t, recovery requires r >= t. The professor suggests Shamir and allows either a system-defined or user-defined threshold. This resolves the requirement ambiguity. The subsequently approved configurable policy is recorded above; library and implementation approval remain separate.

Example: 4-of-5 permits recovery with any four valid shares; all five also suffice. Three do not suffice. The project selected the owner-configurable policy recorded above; its implementation still requires validation.

Evidence: screenshot supplied by Fábio in this conversation on 2026-11-21. The email date is not visible; retain the original correspondence and add its actual date/reference before final submission.

## Proposals and open questions

### Remaining decisions presented as one baseline

Fábio requested all remaining questions together, received explanations and subsequently approved the baseline explicitly. [REMAINING-DECISIONS.md](../../architecture/DECISIONS.md) holds the accepted details; this historical discussion is superseded by the acceptance above. Service releases, accounts/budget, backup feasibility and dates still require confirmation.

### Consolidated document review — AI suggestions pending human review

Reference: `docs/history/architecture/Decisoes_Consolidadas.docx`, SHA-256 `3000990DAAFCD162707FA447E0D3A0A9A5817B4C5F707C3CF94FCE2CC206679B`, inspected on 2026-11-21. The analysis concerns technical content and tables, not rendered Word layout. Later edits require checking whether these findings still apply.

The consolidation resolves earlier points: plain JavaScript without React; Shamir notation/field distinction; direct versus threshold sharing; collaboration-session fields; OIDC validation; candidate services distinguished from approved ones; and explicit acceptance/traceability tables. Keep these improvements rather than treating them as missing.

| ID | Review point | Suggested resolution / validation |
| --- | --- | --- |
| R01 | DEC-03/04 invalidate or delete pending re-encrypted contributions, but do not explicitly state how historical database backups, queues and retries protect those contributions. RSA-only contributions could survive deletion of the file's KE in system-controlled copies. | Apply the same per-file deletion protection before persisting pending contributions, or justify a nonpersistent design covering retries/logs/backups. Test deletion followed by restore with a requester who already possesses its own share but had not received other contributions before deletion. This is a design gap to resolve, not a demonstrated implemented vulnerability. |
| R02 | DEC-03 closes the request after k-1 distinct authorised contributions, before the requester can verify their decrypted contents. Valid participant signatures do not establish that the submitted shares are correct. | Define retry/replacement or a new collaboration attempt with other participants while retaining consent, expiry and replay rules. Test an authorised participant submitting a signed invalid share; do not confuse sender authentication with share validity. |
| R03 | DEC-05 says the challenge is consumed atomically after successful verification in one passage, but says it is consumed BEFORE signature verification in the registration/login reinforcement passage. | Specify one state machine: session-bound challenge, validation of signature/purpose/expiry, then an atomic single-use transition before issuing a session. If intentionally invalidating on failed attempts, describe that policy and its denial-of-service implications. Test two simultaneous valid responses: at most one session is issued. |
| R04 | DEC-06 asks the audit key manager to refuse non-increasing checkpoint sequences. A normal signing key API does not by itself supply this stateful monotonicity rule. | Identify the trusted component storing per-chain sequence state, atomic/idempotent signing behaviour, restart/restore treatment and source of trust. Treat this as additional service logic unless the selected product documents the capability. |
| R05 | Annex A leaves signature/AES tag formats open, although DEC-06 fixes ECDSA r||s to 64 bytes and its file-envelope table uses ciphertext+tag. | Select one normative contract, reference it everywhere, define exactly what bytes are hashed/signed (excluding the signature field itself), and agree test vectors across browser/backend. Map appendix fields to actual endpoints/migrations before implementation. |
| R06 | Some editorial references and summary claims lag behind the main decisions. DEC-04 points to authentication figures and DEC-05 to audit figures; the identity summary table names Authentik without its candidate qualifier. | Align figure references and label Authentik consistently as pending approval. Add the professor email date/reference without inventing it. Clarify the localhost secure-context exception when describing HTTPS requirements for Web Crypto development. |

Already-recognised conditions remain open implementation choices, not fresh omissions: KMS/backup destruction policy, checkpoint destination/administration, IdP selection, browser trust and retained user copies. Keep the first demo small; diagrams, states and extensive audit monitoring are not evidence of completed implementation.

### Workload redistribution — proposal, not an agreed assignment

Matilde and Chloe should lead their integration surfaces, not be expected to implement every specialist module. Each component owner should deliver code, a clear interface, tests and usage notes. Coordination is not automatic acceptance of new responsibilities.

| Member | Proposed contribution | Boundary |
| --- | --- | --- |
| Matilde | API structure, authentication/session and authorisation, data model/migrations, coordination of backend integration | Integrates agreed specialist modules; does not implement all cryptography, storage provisioning or audit service alone. |
| Chloe | HTML/CSS/JavaScript screens, safe rendering, session/UI behaviour and calls to agreed API/crypto modules | Integrates the browser crypto module; does not design or implement all cryptographic algorithms/authentication backend alone. |
| Alessandra | Browser-compatible crypto module, wrapping/signature helpers and Shamir logic with vectors; key/deletion protocol specification and relevant verification helpers | Supplies callable interfaces/examples to Chloe/Matilde and helps integrate them. KMS product/deployment remains jointly approved with Fábio. |
| Fábio | Service provisioning/permissions, backend S3 connection adapter and integration checks; approved KMS deployment/connection work later | Delivers infrastructure/storage integration rather than requiring Matilde to build it from scratch. New parameters still require explanation and approval. |
| Dani | Audit component/event client and verifier prototype, attack scenarios and automated/manual security tests | Implements the audit responsibility already assigned; Matilde invokes the interface rather than implementing the entire audit subsystem. |
| Benedita | Normative contracts, component/trust-boundary diagrams, resolution of contradictions, integration checklist, documentation and coordination of cross-component review | Helps reduce integration/rework; coding tasks, if any, must be explicitly accepted rather than invented here. |

Before accepting this redistribution, each person reports capacity and existing work. Agree module inputs/outputs, named integration pairs, reviewers, a midpoint checkpoint and core versus deferred targets. No member gains permission to use AI directly through this redistribution: only Fábio and Benedita remain authorised AI users.

## Actions agreed by the team

| ID | Action | Owner | Due date | Acceptance evidence | Status |
| --- | --- | --- | --- | --- | --- |
| A01 | Maintain these notes from discussion reported by Fábio | Codex, with Fábio reviewing accuracy | During this meeting | Notes reflect reported decisions and distinguish unresolved items | In progress |

## Validation results reported during the meeting

No new test results reported yet. For each result, record the tester, component/version, expected and actual behaviour, and evidence without credentials.

## Meeting close

- Accepted technical baseline and member objectives: recorded above; individual capacity confirmation pending.
- Integration checkpoint: pending.
- Next sprint/review date: pending.
- Blockers and assigned follow-up: pending.
- Human review of these notes: pending.
