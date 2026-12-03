# Audit verification (DEC6)

`app/audit_verify.py` and `scripts/audit_verify.py` verify the audit log independently of the application.

| Check | Detects | Does not detect |
| --- | --- | --- |
| Hash chain `H_i = SHA-256(H_{i-1} ‖ R_i)` | A modified record; a deleted or inserted record in the middle | A dropped tail; a fully rewritten, self-consistent chain |
| Signed checkpoint (ECDSA P-256 over chain id, sequence, last id, last hash, count), kept in the write-once store | A dropped tail (truncation); a full rewrite; a forged checkpoint | Events written after the last checkpoint |

The writer and the verifier share `canonical_event_bytes` and `chain_hash` (`app/auth/audit.py`), so both hash exactly the same bytes.

## Use

```
export AUDIT_DATABASE_URL=postgresql+psycopg://<read-only role>@<host>/<db>
python -m scripts.audit_verify keygen --private-key cp.key --public-key cp.pub
python -m scripts.audit_verify checkpoint --private-key cp.key --out cp-0.json   # store cp-0.json write-once
python -m scripts.audit_verify verify --checkpoint cp-0.json --public-key cp.pub
```

Exit code 0 means verified; 1 prints the first problem, for example `FAIL: audit record 2: record content does not match its hash (modified record)`.

For the hosted DEC-06 store, stage the signed checkpoint locally after downloading it with the independent verifier identity. The CLI uses the trusted public key and a read-only application database. The [Supabase runbook](../../security/supabase/README.md) records the verified access boundary and the uploader handoff.

## Evidence (2026-11-30)

- Unit tests `tests/test_audit_verify.py`: valid chain, modification, deletion, truncation, forged checkpoint, full rewrite.
- File demo database: chain of 39 real records verified; signed checkpoint created and verified.
- Disposable test database: real events written by `record_audit_event`, then record 2 modified and record 3 deleted by direct SQL; both detected.

The guarantee is tamper-evidence, not tamper-proofing. The checkpoint private key must be held by the independent auditor, not by the application server.
