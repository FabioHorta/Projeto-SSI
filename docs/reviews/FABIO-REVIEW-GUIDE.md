# Fábio's pending human reviews — guide

Prepared by AI (Claude Code) on 2026-11-27 as a checklist only. **It is not a review.** Fill in the decision columns yourself after checking. Record anything you reject or change, because those items also feed the presentation slide "changes made to chatbot suggestions".

## A. File repository and service (`backend/app/files/`)

| # | Check | Where | How to prove it | Decision / justification |
| --- | --- | --- | --- | --- |
| A1 | Every query is scoped by `owner_id`; no route trusts a client-supplied owner | `repository.py` (`get_file`, `list_files`, `lookup`), `router.py` (`_owner`) | Read the `where` clauses. `test_file_router.py::test_list_filters_other_owner…`; E2E "another user is denied" | |
| A2 | Pending, failed and tombstoned files are never returned | `repository.get_file`/`list_files` (`status == "ACTIVE"`), `permissions.can_read_file` | E2E "pending file is not readable" and "deleted file stays inaccessible" | |
| A3 | Activation happens only inside one transaction with its audit row; an audit failure rolls back | `repository.complete`, `_audit_file_event` | `test_postgres_owner_repository.py::test_postgres_audit_and_activation_rollback_together` | |
| A4 | Leases use the database clock and a stale worker cannot commit | `acquire`, `_live`, `_live_deletion` | `test_file_lifecycle_workers.py::test_stale_deletion_lease_cannot_advance`; `test_upload_coordinator.py` | |
| A5 | Only existing KEs are used by the web runtime (no key creation path) | `service.ExistingKeyWrapping`, runtime AppRole policy | `infra/test_kms_workload_policies.py::test_runtime_cannot_create…`; E2E "upload stays pending" | |
| A6 | Metadata reads skip the ciphertext but still verify signature and digests (**security trade-off**) | `service._release`, `crypto.verify_signed` | `test_owner_file_service.py::test_metadata_read_rejects_tampered_stored_artifacts` | Daniel confirmed on 2026-12-01. Alessandra's confirmation is pending. |
| A7 | Pagination cursor cannot reach another owner's files | `router._decode_cursor`, `repository.list_files` | `test_postgres_list_pages_cover_every_active_file_once_and_only_the_owners` | |
| A8 | Deletion: access is blocked in the same transaction as the intent; each step is confirmed; the web role cannot advance | `request_owner_deletion`, `advance_deletion`, `deletion.py` | `test_file_lifecycle_workers.py`; E2E "web runtime role cannot advance deletion states" | |
| A9 | Error responses reveal no internals (generic 404/503) | `router._problem`, the `except Exception` blocks | Read them; check `test_file_router.py` error cases | |

## B. Infrastructure added today

| # | Check | Where | Decision / justification |
| --- | --- | --- | --- |
| B1 | `cloud-kms-deleter` can only read and delete keys | `infra/kms-workloads.py::policy("deleter")` | |
| B2 | `cloud_app` has only `SELECT, INSERT` on `file_deletions`; `cloud_file_worker` grants are minimal | `infra/restricted-access.py`, `infra/file-demo.py::WORKER_GRANTS` | |
| B3 | File demo exposes only loopback ports; nginx serves only app files | `deploy/file-demo.yaml`, the nginx config in `file-demo.py` | |
| B4 | `container_guard` allows exactly one extra origin | `backend/scripts/container_guard.py::ALLOWED_ORIGINS` | |
| B5 | Accept or reject: the demo OpenBao uses one unseal share (local demo only) | `infra/FILE-DEMO.md` | |

## C. AI interaction records in your name (`docs/deliverables/05-ai-usage/fabio-interactions/`)

For each record you keep for deliverable (v):

- [ ] The verbatim prompts match what you actually wrote. Open the original conversation and compare.
- [ ] The "AI response — summary" sections are fair, and nothing is claimed as verified that was not.
- [ ] There are no credentials, tokens or private data.
- [ ] The "Human critical review" table names the right people and shows **Pending** until each review is done.
- [ ] You picked the **main** prompts for the report. The assignment asks for proportionate reporting, not all 30 records.

## D. List of AI suggestions you rejected or changed (needed for the presentation)

Examples from the 2026-11-27 session that you can confirm and justify in your own words:

| Suggestion | What you decided | Why |
| --- | --- | --- |
| Continue the full untangle refactor | Stopped after the inventory | The assignment assesses design documents, not refactoring |
| Composite index (P3) | Not added | `EXPLAIN` showed it was unnecessary |
| Using the project OpenBao for the deleter role | Built an isolated demo instead | Avoids handling the real unseal shares |
| Creating the OIDC staging client in the shared Authentik | Deferred | It would change the working authentication demo |
| *(add your own)* | | |
