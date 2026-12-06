# Audit failed-write contingency and recovery

`AUDIT_CONTINGENCY_PATH` must be an absolute path on durable storage writable only
by the reviewed audit processes. The local demo uses
`/var/lib/ssi-audit/contingency.sqlite3` in `file_demo_audit_contingency`, shared
between backend and lifecycle workers. This volume contains sensitive audit data;
do not serve it through nginx, publish it, or delete it to unblock the service.

When an SQL audit append/commit failure is raised inside the common writer, the
candidate event is retained with a random contingency event ID and SHA-256 digest.
Pending events or recorded ID conflicts suspend further audited writes. SQLite
uses synchronous durable commits. The original candidate is unconfirmed: a
database commit exception does not prove whether the business operation committed.

After fixing the audit dependency, an operator supplies a reviewed PostgreSQL
audit-writer connection in `AUDIT_DATABASE_URL` and runs, inside the environment
that can access the journal and the database:

```text
python -m scripts.recover_audit --journal /var/lib/ssi-audit/contingency.sqlite3
```

Do not put the database password in command history. Supply the connection through
the operator's protected environment. Recovery holds the audit advisory lock,
checks the digest, and records an `audit.contingency.recovered` SQL receipt with
`ERROR` outcome and `operation_result=UNCONFIRMED`. It does not retry the business
operation. The original bytes remain in the journal. If SQL commits but the local
acknowledgement is interrupted, the same receipt is found on retry; no duplicate
recovery event is appended. Conflicting IDs or changed bytes require incident
review rather than automatic deletion or replacement.

This covers failures raised inside the writer. With `commit=False`, a later
commit failure in a caller's enclosing transaction is not captured automatically.
The journal is durable across container restart, not independent of a host
administrator who controls the journal and database. A separate custody/backup
policy and end-to-end producer coverage remain required for full SR-17 acceptance.

## Independent checkpoint policy

The verifier can require a trusted chain, minimum sequence and maximum age:

```text
python -m scripts.audit_verify verify --checkpoint CHECKPOINT.json --public-key TRUSTED.pem --expected-chain-id audit-main --minimum-sequence 12 --max-age-seconds 180
```

An optional `--expected-last-hash` pins the exact anchored hash and must be updated
only from an independently trusted observation. Do not copy trust parameters from
the same untrusted checkpoint being checked. Stale and future-dated references
are refused under the age policy. These checks do not publish checkpoints, create
an independent witness, or prove that an unanchored tail has not been removed.
