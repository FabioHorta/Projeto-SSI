# Upload recovery: approved scoped implementation

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-26. Fabio approved implementing the previously explained coordinator and failure tests against simulated interfaces. No real DB migrations, service start, production bindings or replacement crypto/audit are authorized by this stage.

## Design

Public states remain pending/completed/failed. A repository atomically reserves an owner-scoped operation UUID, file/revision and canonical-payload fingerprint. It must retain terminal outcomes at least 24 hours, unresolved operations indefinitely until resolved, and permanent file/revision uniqueness/tombstones independently. It grants bounded expiring leases with fencing tokens; only the current lease may update/activate/fail an operation.

Canonicalisation/signature/key verification is a mandatory injected crypto interface. No substitute JCS or signature verifier is shipped. Hashing uses domain-separated, length-prefixed canonical manifest/metadata and decoded content/signature/RSA wrapper, not multipart framing. An identical completed retry returns its cached result without new wrapping, storage writes or success audits. Changed data conflicts; owner mismatch is forbidden.

After validation/reservation, a trusted wrapping gateway protects the RSA-wrapped key. This gateway must enforce a live reservation/tombstone check and keep provisioning credentials out of normal runtime; it is not an implementation granting the API provisioner access. Only the KMS envelope and encrypted/canonical artifacts may be persisted, never the raw RSA wrapper before its KE layer. An uncertain wrapping/checkpoint result remains pending; no blind key recreation/deletion.

Storage is probed before conditional creation. Existing matching ciphertext can complete a lost-response upload; different ciphertext triggers a durable terminal failure/quarantine, never overwrite/delete. Unknown GET/PUT or checkpoint/activation outcomes stay pending. The audited activation repository operation must atomically append the unique success event, activate the file and complete the operation using Matilde's transaction/Dani's writer. No independent audit chain is added.

This increment implements client-assisted reconciliation: an identical retry supplies the original encrypted parts. It does not implement an autonomous worker retaining an entire upload across crashes. In particular, a lost KMS response before checkpointing may require a safe repeat wrap through the trusted gateway; it never authorizes key recreation. Persistent adapters, actual fencing/transactions, quota/lease/retention enforcement, crypto and durable audit remain team dependencies.

## Tasks and evidence

- [x] Write failure tests for identical/conflicting retries, owner isolation, lost storage response, dependency failures, unknown commit, audit failure, ciphertext mismatch, concurrent attempts and stale fencing.
- [x] Implement typed ports and coordinator, no default/in-memory production repository and no automatic deletion or sleep/retry loops.
- [x] Run the coordinator/contract/router tests, review invariants and document exact adapter requirements.
- [x] Update Fabio's status, teammate handover and AI usage with actual results/limitations. No commit/push.

Approaches: a real ORM service now would overwrite unprovided teammate responsibilities; waiting would prevent useful failure testing. The selected coordinator with explicit persistent ports prepares the integration while leaving real infrastructure guarantees unclaimed.

Recorded outcome: 23 recovery cases passed; complete backend suite 97 passed with 12 subtests and one existing dependency deprecation warning. Read-only AI review completed; error precedence was corrected with a regression test. Real adapters/crypto/audit/wrapping gateway and human integration review remain pending. No services or Git history changed.
