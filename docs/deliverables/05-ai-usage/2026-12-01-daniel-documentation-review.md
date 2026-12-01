# Daniel — AI use and critical analysis

Date: 2026-12-01. Documentation source baseline: 8e5a703. Course context: [TASKS-NOW](../../sprints/TASKS-NOW.pdf) and [REPORT-GUIDE-PT](../../sprints/REPORT-GUIDE-PT.pdf).

**Request summary.** Prepare and revise Daniel's documentation using the repository evidence, preserve the requirement IDs and compare two recorded AI outputs.

**AI contribution.** OpenAI Codex drafted and edited sections of the five deliverables, compared source and recorded results, proposed a recommendation on the metadata endpoint and prepared the §6 entry. Daniel's personal review is pending.

## Output 1 — metadata read without fetching file ciphertext

**Actual source.** [Fábio's Claude Code session](fabio-interactions/2026-11-27-claude-code-session.md), read-path optimisation. The output separated metadata verification from the content stream and used a benchmark to assess costs. The archive reports corrections to its original baseline and service double.

**Critical comparison.** Metadata is sufficient to verify the stored signed metadata, context and wrapper. It cannot certify the current availability or integrity of the separately stored ciphertext. Inspect `test_metadata_read_does_not_fetch_ciphertext_but_content_read_still_verifies_it` and `test_metadata_read_rejects_tampered_stored_artifacts` in the [owner service tests](../../../backend/tests/test_owner_file_service.py). These exercise the contract and negative data cases. Benchmarks with in-memory doubles do not quantify production performance.

**Proposed disposition.** Retain with conditions. Check the digest at every content release and preserve client verification of signed context and GCM before plaintext use. Report late content faults to the user. Confirm separately with Alessandra and enter the actual decision/revision/date in the [contract](../../architecture/OWNER-ONLY-CONTRACT.md). That agreement is pending in the recorded source.

## Output 2 — common audit hashing function and signed checkpoints

**Actual source.** [Fábio's recorded Codex session](fabio-interactions/2026-11-30-demo-ui-completion.md), audit verifier and ECDSA checkpoints. The response states that writer and verifier use a shared hashing function.

**Critical comparison.** Reuse reduces accidental differences. It gives the verifier the same assumptions about encoding as the writer. The prototype hashes the previous digest and event bytes. DEC-06 additionally binds the event sequence, so shared serialisation alone cannot check compatibility with that formula. Compare [their implementation](../../../backend/app/auth/audit.py) with [the proposed design](../03-security-mechanisms/REPORT.md#8-audit-integrity-and-independent-verification). The [alteration/middle-gap run](../04-validation-plan/evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt) and the [local checkpoint run](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt) substantiate those observations. The latter uses a supplied public key and local reference. Those tests are insufficient for claims of independent canonical compatibility, truncation protection against an external latest reference, or detection of events the application never emitted.

**Proposed disposition.** Keep local verification as scoped evidence. Report signature, chain and retention results separately. Cover externally observed state, forward progress, conflicts and expiry under T15/T16, and exercise an independent canonical fixture before claiming interoperability.

## Confirmation for §6

Daniel's decisions, corrections and review date remain pending in the [human review register](REPORT.md#6-human-review-register).
