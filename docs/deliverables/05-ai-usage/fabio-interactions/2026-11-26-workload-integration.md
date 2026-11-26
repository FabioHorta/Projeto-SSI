# Fabio: workload integration and verification — 2026-11-26

## User instruction

“faz o que for mais seguro e o que e dado nas aulas”

The user requested the safest approach consistent with the course after discussing the provisioning ACL and cleanup of interrupted synthetic tests.

## AI contribution and rationale

- Corrected the provisioner key path to `transit/keys/+`: one path segment, avoiding overlap with the separate configuration subpath. This covers key names inside the dedicated application Transit engine; the application additionally enforces canonical file UUID names. The ACL itself does not enforce that UUID naming convention.
- Kept runtime encryption/decryption separate from provisioning. Provisioning cannot encrypt, export, rotate, delete keys or create administrative tokens. Its configuration permission enables deletion eligibility; it does not grant permission to perform deletion.
- Used a temporary recovered administrative token for synthetic setup/cleanup, with immediate revocation. No permanent root credential was restored.
- Grounding: lecture-5, pages 4–5, resource mediation and ACL/capability access control; lecture-6, page 5, broken access control/IDOR. OpenBao path syntax, AppRole and token lifetimes are implementation choices, not claims that these products are taught in the slides.

## Evidence

- Live workload exercise passed using the actual adapter code: provision, wrap and unwrap, followed by negative permission checks and synthetic cleanup.
- Recovery verification confirmed restricted login, denied direct administration, two-share recovery and immediate temporary-root revocation.
- Four offline policy tests and sixteen KMS/workload adapter unit tests passed.
- Recovery used locally held shares: independent custody is still pending.

## Other integration work in this session

- Imported Benedita's contract modules and tests verbatim from Contract 67562b6, preserving her authorship.
- Added a file router factory with mandatory service, authenticated-session and CSRF dependencies. A concrete persistent service, cryptographic verification and durable audit integration remain dependencies; this is not a completed secure upload API.
- Established the explicitly authorized isolated ngrok hello-world endpoint. It does not publish project files, the actual application or infrastructure administration.
- Verified that the installed Authentik serializer accepts the strict localhost callback. Provider registration and an actual browser login remain pending.

## Human review

Fabio selected the safest course-aligned approach after the explanation. This authorizes execution, but does not establish an independent code review. Team review of the implementation and the documented limitations remains required. No commit or push was performed.

## Follow-up: explanation requested for human analysis

### User prompts

> em relacao ao mais seguro e dado nas aulas explica me o que foi feito para eu analisar

> okay adiciona isso a utilizacao de IA para ficar registado

### AI response recorded in English

The explanation distinguished course concepts from project-specific configuration. The security objective was to reduce each component's privileges through access control by function and resource, rather than claim that the complete system is already secure.

#### Separate technical identities

| Identity | Purpose | Allowed operations | Operations withheld |
| --- | --- | --- | --- |
| Runtime | Normal backend use | Wrap and unwrap material using existing application keys | Key creation, configuration, export and deletion |
| Provisioner | Prepare a key associated with a file | Create keys with approved parameters and enable deletion eligibility | Encryption, export, rotation, deletion and administrative token creation |

Compromise of either identity does not automatically grant the other's full capabilities. These are technical service identities, not user authentication roles.

#### ACL path correction and scope

The initial creation path, `transit/keys/file-*`, was replaced with `transit/keys/+`. The single-segment wildcard avoids overlap with configuration subpaths, which have their own rule. The ACL covers key names within the dedicated application Transit engine; canonical file UUID naming is enforced by application code, not by this ACL. A compromised provisioner credential could therefore create other key names within that engine. This residual risk must remain visible during review.

#### Key configuration

| Parameter | Value | Meaning |
| --- | --- | --- |
| `type` | `aes256-gcm96` | AES-256-GCM with a 96-bit nonce |
| `exportable` | `false` | Disables the key export feature |
| `allow_plaintext_backup` | `false` | Disables the corresponding plaintext key backup feature |
| `deletion_allowed` | `true` | Makes the key eligible for deletion without granting deletion permission to the provisioner |

The application design sends the already owner-wrapped material to OpenBao, not the plaintext file encryption key. A separately authorized deletion workflow is still required. These settings and tests do not establish erasure of snapshots or other copies.

#### Temporary administration and recovery limitation

The authorized maintenance used two recovery shares to obtain temporary administrative access. The token was revoked immediately afterwards; no permanent root token was restored. Both shares are still held on Fabio's PC. This validates the local recovery mechanism but does not demonstrate approval by two independent custodians.

#### Validation and its limits

The real exercise checked synthetic key provisioning, wrap/unwrap, rejection of forbidden operations, synthetic cleanup and temporary-root revocation. Local checks comprised four policy tests, sixteen KMS/workload adapter tests and thirty-seven contract/router tests: fifty-seven local tests in total. The contract/router tests were rerun successfully from the backend directory after an initial collection failure caused by running from the wrong working directory. Passing these checks does not establish end-to-end application security, actual browser cryptographic correctness or completed secure file activation.

#### Course alignment

- Theory lecture 5, pages 4–5: resource mediation, access control lists and capabilities support the separation of permissions by resource and function.
- Theory lecture 6, page 5: broken access control and IDOR support checking file ownership before allowing access.
- OpenBao, AppRole, wildcard syntax and token lifetimes are project implementation choices; they were not presented as configurations explicitly taught in the slides.

The explanation identified provisioner credential scope and independent recovery-share custody as the main points requiring human review. Fabio requested that this explanation be recorded. That request does not establish that he independently reviewed the code or that the outstanding limitations have been resolved.
