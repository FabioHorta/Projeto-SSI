# Demo UI evidence (2026-11-30)

Screenshots taken by the real-browser tests in `integration/demo-ui/` (headless Chromium) against the local file demo (`https://localhost:18443`). Synthetic accounts and files only. This shows the mechanisms working in the tested cases; the security argument stays in reports 2–4.

| File | Requirement | What it shows |
| --- | --- | --- |
| 01-login.png | R-D | Login choices: institutional SSO (OIDC) and pseudonymous access |
| 02-keys.png | R-A | Keys created in the browser; private keys kept encrypted locally |
| 03-uploaded.png | R-A | File encrypted in the browser (AES-256-GCM) and uploaded; only ciphertext sent |
| 04-downloaded.png | R-A | Signature, hashes and GCM tags verified before release; bytes identical to the original |
| 05-deleted.png | R-B | Owner-signed deletion accepted (`KE_DESTRUCTION_PENDING`); the worker then reached `DELETED` (per-file KMS key destroyed, ciphertext removed) |
| 12-anonymous-files.png | R-D | Pseudonymous account `anon-…` (no email) uploading a file |
| 13-anonymous-relogin.png | R-D, R-E | Re-login by ECDSA challenge-response only; same identity and files; all its actions are in the audit log |
| 21-collective-shared.png | R-C | File shared 3-of-3 (Shamir); one RSA-encrypted share per participant |
| 22-collective-approve.png | R-C | A participant approves by re-encrypting only their own share to the requester |
| 23-collective-k-minus-1.png | R-C | With 2 of 3 shares (k-1) opening is refused |
| 24-collective-opened.png | R-C | With 3 of 3 the key is rebuilt in the requester's browser and the file decrypted |

Related results (terminal, same date): audit chain of 156 real records verified and a signed checkpoint validated (`backend/docs/AUDIT-VERIFY.md`); 415 backend and 82 frontend tests passed.
