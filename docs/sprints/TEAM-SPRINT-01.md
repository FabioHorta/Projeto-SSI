# Sprint 01 — Team architecture and encrypted file flow

Status: proposal for team review, prepared on 2026-11-20. Dates, capacity and commitments must be accepted by the team. This plan does not authorise new implementation before the relevant design and parameter review.

Coordinator: Benedita. Participants: Benedita, Fábio, Alessandra, Matilde, Chloe and Dani. Target for accepted tasks: the next sprint meeting, on a date agreed during planning.

## Objective

Close the architecture and component contracts, then demonstrate an authenticated user uploading a small synthetic file encrypted in the browser and downloading/decrypting it locally. The backend stores ciphertext and protected file keys, without receiving plaintext file keys in the normal flow. Another user must be denied access to that file.

Documentation remains the primary deliverable; the application demonstrates the proposed design. This first flow does not satisfy every project requirement or establish security against malicious server-delivered browser code.

## Starting point

- PostgreSQL/MinIO and local persistence checks: available; see `infra/VALIDATION.md`. Restricted application identities remain pending.
- Independent local setup: available; another member must still verify it on their PC.
- Benedita's architecture: JPEGs in `docs/architecture/`. Browser AES-GCM, RSA-OAEP key protection and encrypted local private-key storage are proposals to formalise and review.
- Chloe's frontend branch and draft PR were shown in the conversation. Review the actual branch before assigning remaining work; this local branch contains only its README.
- Backend/crypto: only READMEs are present locally; ask the owners about existing work before duplicating it.
- Git: local secret scanning tested; remote declaration rejection demonstrated. Successful PR validation and required-check enforcement still need confirmation.

The earlier infrastructure-only proposal is retained in [SPRINT-01.md](SPRINT-01.md) as preparation history. This document is the team planning proposal.

## Planning meeting agenda

Suggested duration: 60 minutes; adjust to availability.

| Time | Topic | Lead | Outcome |
| --- | --- | --- | --- |
| 0–10 min | Existing work, requirements and capacity | Benedita; everyone | Shared baseline, dates and realistic workload |
| 10–25 min | Encryption, keys, browser trust and deletion | Benedita / Alessandra; Dani challenges | Decisions D01–D04 or named blockers |
| 25–40 min | API, frontend, DB, storage and audit contracts | Matilde / Chloe / Fábio / Dani | Agreed interfaces and synthetic fixtures |
| 40–50 min | Requirements, attacks and evidence | Matilde / Dani | Initial threat model and validation matrix |
| 50–60 min | Owners, priorities and integration checkpoint | Benedita; everyone | Accepted tasks, reviewers and next meeting |

## Decisions required before dependent implementation

| ID | Decision | Participants | Required written outcome |
| --- | --- | --- | --- |
| D01 | Where encryption happens and what is trusted | Benedita / Alessandra / Chloe / Dani | Approve/amend browser encryption; address XSS and malicious server-delivered JavaScript. |
| D02 | Algorithms and formats | Alessandra / Matilde / Chloe | Secure key generation; AES-GCM nonce/tag rules; RSA-OAEP parameters; versioned formats; binding of file IDs/metadata; authentic association of public keys to users. No implicit defaults. |
| D03 | Private-key lifecycle | Benedita / Alessandra / Chloe / Matilde | Key creation, PBKDF2 parameters, salt/nonce storage, unlock/logout, device/browser-data loss, password changes and recovery policy. Separate login from key-unlock credentials. |
| D04 | Sharing and cryptographic deletion | Alessandra / Benedita / Dani | Ask professor about “inferior ou igual”; propose t-of-n only with explicit interpretation. Decide whether owner-only and threshold access are separate modes: a complete owner-wrapped key must not bypass a claimed threshold. Define deletion limits for wraps, shares, backups and client copies. |
| D05 | Authentication and authorisation | Matilde / Benedita / Dani | Select real minimal demo authentication; file ownership and denied responses; route to SSO and pseudonymous traceability. A supplied user ID is not authentication. |
| D06 | API and service permissions | Matilde / Chloe / Fábio / Alessandra | Request/response fixtures, ciphertext layout, upload limits, metadata handling, schema/migration ownership, bucket operations, restricted roles and partial-failure cleanup. |
| D07 | Audit model | Dani / Matilde / Benedita | Actor/event identifiers, permitted log readers, sensitive fields and verifiability design. Hash chaining alone does not prevent privileged rewriting/truncation without a protected external reference. |
| D08 | Git and AI declarations | Fábio / Benedita; everyone | PR process, human review and evidence of required-check activation. Only Fábio/Benedita directly use AI for project tasks. |

For each decision: record the selected option, justification, course/external reference, owner and reviewer. Give unresolved decisions an owner and next action. Fábio must receive an explanation of infrastructure parameters and approve them before implementation.

## Outputs due by the next sprint meeting

These are proposed targets, not commitments already made by the named people.

| ID | Owner | Output | Dependencies | Acceptance and reviewer |
| --- | --- | --- | --- | --- |
| BEN-01 | Benedita | Typed architecture, trust-boundary/component diagrams, upload/download/key-lifecycle flows and decision register | D01–D07 | Location and permitted readers identified for each sensitive value; assumptions/gaps explicit. Matilde and Dani review. |
| BEN-02 | Benedita | Integrated outline of deliverables 1–5 and meeting decisions | Everyone | Consistent terminology, dates and accepted ownership recorded; everyone checks their contribution. |
| FAB-01 | Fábio | Independent setup walkthrough and updated infrastructure contract | D06; another member | Other PC starts services with its own credentials/data; connection settings agreed with Matilde. |
| FAB-02 | Fábio | Private bucket, restricted database/storage identities and repeatable provisioning | D06; parameter approval | Required operations succeed and out-of-scope operations fail. No admin credentials in browser/backend configuration. Matilde and Dani review. |
| FAB-03 | Fábio | Verified declaration checks and own implementation interaction records | D08; GitHub access | Incomplete PR fails, truthful complete PR passes; branch enforcement separately evidenced if access/plan permits. Draft status alone is not evidence. |
| ALE-01 | Alessandra | Browser-compatible crypto specification/module and test vectors: encrypt/decrypt and wrap/unwrap | D01–D03 | Exact-byte round trip; wrong key/tampered ciphertext/tag rejected; nonce strategy explicit. Chloe integrates; Dani reviews. |
| ALE-02 | Alessandra | Sharing/deletion design; isolated threshold proof of concept if clarification permits | D04 | Confirmed 4-of-5 example recovers with any four shares; three do not yield usable recovery. No full-key bypass. Do not claim completed application sharing/deletion. |
| MAT-01 | Matilde | Initial functional/security requirements and threat model | Assignment; D01–D07 | Requirement IDs, assets, threats, trust boundaries, assumptions and test criteria. Alessandra/Dani support; Benedita integrates. |
| MAT-02 | Matilde | Minimal authenticated API, schema/migrations, ownership enforcement and ciphertext/metadata persistence | D05–D07; FAB-02 | Owner flow works; unauthenticated/second-user requests denied; partial failures handled; parameterised SQL. Dani reviews. |
| CHL-01 | Chloe | Review existing frontend; implement upload/download, key unlock, errors and API/crypto integration | D02/D03/D05/D06; ALE-01; MAT-02 | Small synthetic file encrypted/decrypted locally; no plaintext keys uploaded; user-controlled text/errors rendered safely. Matilde/Dani review. |
| DAN-01 | Dani | Threat-based security test matrix and executable/manual cases | MAT-01; D01–D07 | Cover authorisation, tampering, XSS/injection entry points, keys and service permissions; expected/actual results recorded. Matilde reviews. |
| DAN-02 | Dani | Audit event contract, first event capture and integrity-verification proof of concept | D07; MAT-02 | Allowed/denied operations logged without secrets; selected mutation detection demonstrated; rewriting/truncation limitations explicit. Alessandra/Matilde review. |

## Sequence and scope control

1. Agree contracts before dependent implementation. Do not wait for finished components to discuss interfaces.
2. Work in parallel using synthetic fixtures: architecture, API/schema, frontend, crypto module, service identities and tests/audit contract.
3. Schedule an integration checkpoint before the next sprint meeting. Integrate one small file round trip first; then test denial and tampering.
4. If capacity is insufficient, prioritise reviewed architecture, minimal owner-only flow and negative tests. Reduce sharing/audit prototypes to reviewed designs with explicit follow-up tasks, without dropping the assignment requirements.

Automated XSS/SQL-injection static analysis remains deferred pending Fábio's proposal review and approval. Prevention and manual/behavioural security tests remain part of this sprint. No public ngrok tunnel is required for this first local flow.

## Validation matrix

For each case record date, tester, commit/component version, expected/actual result and evidence without secrets. Use Passed, Failed, Blocked or Not run; never treat missing evidence as success.

| ID | Case | Expected result |
| --- | --- | --- |
| V01 | Startup on another PC | Services healthy with independent credentials and data. |
| V02 | Owner upload/download | Restored bytes equal original; object is ciphertext; normal API traffic contains no plaintext AES/private keys. |
| V03 | Tampering / wrong key | Decryption rejects altered ciphertext/tag or wrong key without displaying unauthenticated content. |
| V04 | Authorisation | No login and another authenticated user are denied the object and protected key, including modified file IDs. |
| V05 | Service privileges | Necessary DB/S3 operations succeed; operations outside agreed permissions fail. |
| V06 | XSS / injection | Payloads in filenames/metadata/text do not execute; SQL input remains data; user input is not executed as system commands. Agree test entry points with Matilde/Chloe. |
| V07 | Failure and key lifecycle | Upload failures handled without secret leakage; reload/unlock/logout follow D03. No claim of guaranteed JavaScript memory zeroisation. |
| V08 | Audit | Allowed/denied events recorded; no keys/passwords; demonstrate only the integrity properties actually implemented. |
| V09 | Threshold prototype | If accepted, show 4-of-5 recovery and insufficient-share rejection; tests alone are not a mathematical secrecy proof. |
| V10 | Git declaration | Truthful incomplete/complete declarations fail/pass respectively; verify required merge blocking independently of draft/review restrictions. |

## Assignment and course alignment

Materials below are local reference files, not included in Git. Final deliverables must cite the relevant pages/sections and externally justify implementation details not explicitly taught.

| Topic | Foundation |
| --- | --- |
| Security engineering and five deliverables | Assignment `TW-proposals (1).pdf`, pp. 3–7; documentation is primary, LaTeX preferred. |
| Secure files, sharing, deletion, SSO/anonymity with traceability and immutable auditing | Assignment proposal 4, p. 9. Track all requirements even when deferred from the first demo. |
| Symmetric cryptography, hashes and MACs | `Aulas_Teoricas/lecture-1.pdf`; externally justify AES-GCM/Web Crypto parameter choices. |
| Public/private keys and OAEP | `Aulas_Teoricas/lecture-2.pdf`, especially p. 3. |
| Shamir threshold | `Aulas_Teoricas/lecture-4.pdf`, section 3, pp. 3–4: minimum k+1 shares among n; clarify assignment wording. |
| Resource separation / access control | `Aulas_Teoricas/lecture-5.pdf`. |
| XSS, injection, sessions and object access | `Aulas_Teoricas/lecture-6.pdf`; XSS pp. 3–5. |
| Threat modelling and requirements | `Aulas_Teoricas/lecture-9.pdf`. |
| Password-derived keys | `Aulas_Praticas/lab-3.pdf`; browser storage and exact parameters need further justification. |

The lecture/lab folders are siblings of the project folder, under SSI. This table maps topics, not claims that the notes prescribe every implementation choice.

## Documentation increment for each deliverable

| Deliverable | Output by review | Lead and support |
| --- | --- | --- |
| 1 | Architecture, flows and deployment description | Benedita; Fábio and Chloe |
| 2 | Requirements, assets, threats and assumptions | Matilde; Alessandra and Dani |
| 3 | Mechanisms, parameters, key lifecycle and service permissions | Alessandra; Fábio, Matilde and Dani |
| 4 | Test matrix, actual results and blocked/not-run cases | Dani; Alessandra and Matilde |
| 5 | Relevant prompts/results and human critical review | Benedita and Fábio; independent reviews by others |

Only Benedita/Fábio directly interact with AI for project tasks. Other members review and critique outputs. Disclose AI use as required by the assignment; retain the exclusion of earlier preparation from the interaction logs.

## Definition of done and sprint review

A task is done when its agreed output is available, acceptance criteria are met or deviations explicitly accepted, results are recorded, a named human reviewer has assessed it and documentation is updated. A mocked login is not proof of secure authentication.

At the next sprint meeting demonstrate the owner round trip, access denial and tampering rejection; review diagrams and evidence; then review the optional prototypes. Record unfinished work and blockers. Select the next sprint from threshold integration, deletion, SSO/pseudonymous traceability, stronger audit guarantees and remote access after local authentication works.

## Decisions to complete at planning

- Accepted start and next sprint meeting dates:
- Capacity and accepted tasks per member:
- Decisions D01–D08 accepted/amended:
- Reviewer for each task:
- Integration checkpoint:
- Professor clarification owner and deadline:
- Blockers, owner and next action:
