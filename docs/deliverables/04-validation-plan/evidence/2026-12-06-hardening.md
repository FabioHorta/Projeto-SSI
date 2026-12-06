# Security hardening validation, 2026-12-06

This supplements, rather than replaces, the detailed status matrix. It does not
claim that all 27 attack scenarios have been eliminated.

## Changes and reproducible checks

- **AT-21:** `backend/app/files/owner_deletion_proof.py` checks the persisted
  canonical owner authorization and ECDSA signature in the worker. Owner, file,
  revision, manifest hash and validity at acceptance are bound. Missing and
  altered proofs fail closed. Migration: `d8a21c064001`.
  Tests: `backend/tests/test_owner_deletion_proof.py` and the AT-21 cases in
  `backend/tests/test_file_lifecycle_workers.py`.
- **AT-08:** `backend/app/audit_verify.py` rejects repeated/decreasing IDs,
  malformed checkpoints and actual event edits even if stored hashes have not
  changed. New regression cases failed before the patch and passed afterwards.
- **AT-20:** `frontend/api/client.js` refuses missing pin storage instead of
  silently skipping pinning. This does not authenticate first contact.
- **AT-24:** `backend/tests/test_oidc.py` exercises cookie rotation and revocation
  through the OIDC routes, including an attacker-supplied pre-login cookie.
- **AT-07/T10 subset:** `infra/e2e-owner-flow.py` restores saved ciphertext and
  attempts unwrap with the previously saved DB envelope after KE destruction.
  OpenBao refuses. Full backup/restore and KMS snapshot custody are not covered.
- **AT-15 subset:** the same isolated E2E revokes runtime audit INSERT, checks
  HTTP 503 with no content release, checks rollback of deletion intent, restores
  privileges in `finally`, then confirms recovery. This is not the independent
  durable contingency required by the complete design.

## Observed results

| Check | Result |
| --- | --- |
| Backend `python -m pytest tests -q` | 451 passed; 25 subtests passed; 2 dependency deprecation warnings |
| Frontend `npm test --prefix frontend` | 162 passed, 0 failed |
| Infrastructure `python -m unittest discover -s infra -p 'test_*.py'` | 78 passed; test TLS server emitted a connection-abort traceback; runner exited successfully |
| Real disposable PostgreSQL/MinIO/OpenBao `infra/e2e-owner-flow.py` | 31/31 checks passed |
| Updated local-stack browser `integration/demo-ui/e2e-complete.cjs` with new synthetic profiles | 26/26 checks passed; no page errors |
| Empty PostgreSQL `alembic upgrade head` followed by `alembic check` | Upgrade succeeded; no model/schema differences |
| Ruff and ESLint | Passed |

PostgreSQL unit/API tests used only the explicit disposable
`ssi_security_review_test` database, with a separate
`ssi_migration_review_test` database for migration checks. Browser evidence is in
the local `output/security-review-browser/` directory; it is not a public upload.
No production data was used. The existing local demo was migrated and rebuilt.

## Follow-up correction and final verification

The later 2026-12-06 run additionally implements `frontend/key-trust.js`, mandatory
independent confirmation of both contact SPKI fingerprints in the UI, own-key
comparison against the vault, durable failed-write audit contingency and explicit
recovery (`app.audit_contingency`, `scripts.recover_audit`). The verifier supports
expected chain identity, minimum trusted sequence, exact trusted anchored hash
and maximum checkpoint age. The demo ingress serves the new module and reloads
generated routes on `infra/file-demo.py up`.

- Backend: 456 tests and 25 subtests passed.
- Frontend: 166 tests passed.
- Infrastructure: 78 tests passed, with the previously noted test-server TLS
  connection-abort diagnostic but a successful runner result.
- Browser: 26 checks passed using fresh profiles and independent local-vault
  fingerprint exchange through the UI; no page errors.
- Real disposable PostgreSQL/MinIO/OpenBao: 34/34 checks passed with the durable
  journal enabled. Audit failure persists, subsequent reads stay blocked even
  after INSERT permission returns, explicit recovery acknowledges the event and
  normal operations resume.
- Local demo: contingency configured, zero pending events, gate not blocked.
- All five English report PDFs regenerated from Markdown and rendered for QA.

This supersedes the earlier lack of a first-contact confirmation UI and the
design-only description of failed-write contingency. Automatic independently
fresh publication/alerts, outer-transaction commit failures outside the writer,
host-independent journal custody, complete KMS backup custody and device recovery
remain open. Correct independent fingerprint exchange and honest client delivery
are still trust assumptions.

## Remaining boundaries

Independent KMS custody, complete restore, automatic externally fresh audit
anchoring, durable audit contingency, independent first-contact key verification,
device recovery and IdP/MFA administration remain open. Previously released
plaintext or wrappers cannot be recalled by deleting the server key. A compromised
trusted frontend can use an unlocked vault. These are not reported as passing
attack-prevention tests.
