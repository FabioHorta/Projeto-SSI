# DEC-06 live Supabase permissions — 2026-12-01

**Coverage:** SR-08 (separation of storage privileges), SR-10 (independently readable, unchanged signed checkpoint), T15/T17. Source baseline: `9034ad0` plus the adapter's publishable-key separation in this change.

**Environment:** managed project `ssi-audit`, RJ Industries Free, Frankfurt (`eu-central-1`), status `ACTIVE_HEALTHY`. The private `audit-checkpoints` bucket accepts JSON up to 64 KiB. The policy inventory confirmed RLS and six policies, including restrictive guards for INSERT, SELECT, UPDATE and DELETE. Separate uploader and verifier identities authenticated on the production `ssi-audit` prefix and on the synthetic `permissions-test` prefix. Storage operations below used the two synthetic identities.

**Procedure:** [verify_permissions.py](../../../../security/supabase/verify_permissions.py) generated and signed a synthetic checkpoint with an ephemeral P-256 key and uploaded it using the repository adapter. The verifier retrieved the original bytes and observed the object in a listing. The program exercised the restricted operations and reread the same object with the verifier. Exit code 0. Repository unit tests for the upload adapter and independent verifier: **18 passed**.

```text
PASS SR-08 uploader insert via repository adapter
PASS SR-10 verifier download: HTTP 200
PASS SR-08 verifier lists fixture: HTTP 200
PASS SR-08 uploader update denied: HTTP 400
PASS SR-08 uploader cannot delete fixture: HTTP 200
PASS SR-08 uploader upsert of existing object denied: HTTP 400
PASS SR-08 uploader upsert of new object denied: HTTP 400
PASS SR-08 uploader read denied: HTTP 400
PASS SR-08 uploader list exposes no objects: HTTP 200
PASS SR-08 verifier insert denied: HTTP 400
PASS SR-08 verifier cannot delete fixture: HTTP 200
PASS SR-08 anonymous download denied: HTTP 400
PASS SR-08 unauthenticated public URL denied: HTTP 400
PASS SR-10 original bytes and signature preserved: HTTP 200
Synthetic object SHA-256: 1adf7b723c53d08cc4b93128bd3e20c258a4f0b014c3afde46886544bb727674
```

For denied requests returned as HTTP 400, the test required a recognised denial status in the Storage response. For deletion and uploader listing, HTTP 200 returned an empty array: no object was deleted or disclosed. The test checked the original bytes and ECDSA signature after these requests. A preliminary elimination attempt using a different endpoint was inconclusive; the recorded successful run uses the Storage remove operation.

**Scope:** these results demonstrate the hosted bucket and restricted-identity boundary. The fixture establishes byte preservation and local verification of a synthetic signed checkpoint. Publication frequency, a live application's signing path, freshness/fork monitoring, custody of organisation administrators, and resistance to an administrator changing policies require separate evidence. The Free plan can pause the service. The retention rule is operational, with an end date pending the official assessment date.
