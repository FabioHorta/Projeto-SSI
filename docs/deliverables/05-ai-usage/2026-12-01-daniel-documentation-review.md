# Daniel — AI use and critical analysis

Date: 2026-12-01. Documentation source baseline: 8e5a703. Course context: [TASKS-NOW](../../sprints/TASKS-NOW.pdf) and [REPORT-GUIDE-PT](../../sprints/REPORT-GUIDE-PT.pdf).

**Request summary.** Prepare and revise Daniel's documentation using the repository evidence, preserve the requirement IDs and compare two recorded AI outputs.

**AI contribution.** Daniel did not use AI himself. Fábio used OpenAI Codex to write up Daniel's analysis: Codex drafted and edited sections of the five deliverables, compared source and recorded results, proposed a recommendation on the metadata endpoint and prepared the §6 entry. Daniel confirmed the two decisions below on 2026-12-01. Codex assisted the documentary preparation and technical rationale.

## Output 1 — metadata read without fetching file ciphertext

**Actual source.** [Fábio's Claude Code session](fabio-interactions/2026-11-27-claude-code-session.md), read-path optimisation. The output separated metadata verification from the content stream and used a benchmark to assess costs. The archive reports corrections to its original baseline and service double.

**Critical comparison.** Metadata is sufficient to verify the stored signed metadata, context and wrapper. It cannot certify the current availability or integrity of the separately stored ciphertext. Inspect `test_metadata_read_does_not_fetch_ciphertext_but_content_read_still_verifies_it` and `test_metadata_read_rejects_tampered_stored_artifacts` in the [owner service tests](../../../backend/tests/test_owner_file_service.py). These exercise the contract and negative data cases. Benchmarks with in-memory doubles do not quantify production performance.

**Daniel's decision (2026-12-01).** Accept the separation to avoid reading the complete ciphertext during metadata queries. Authorise both routes, check the digest at every content release and preserve client validation of the signed context and GCM before opening. Report late content faults at opening. The tests support the split and rejection of altered data in the covered cases. Daniel rejected definitive production-speed claims because the benchmark used simulated services. The [route contract](../../architecture/OWNER-ONLY-CONTRACT.md) records his decision. Alessandra's confirmation remains pending.

## Output 2 — common audit hashing function and signed checkpoints

**Actual source.** [Fábio's recorded Codex session](fabio-interactions/2026-11-30-demo-ui-completion.md), audit verifier and ECDSA checkpoints. The response states that writer and verifier use a shared hashing function.

**Critical comparison.** Reuse reduces accidental differences. It gives the verifier the same assumptions about encoding as the writer. The prototype hashes the previous digest and event bytes. DEC-06 additionally binds the event sequence, so shared serialisation alone cannot check compatibility with that formula. Compare [their implementation](../../../backend/app/auth/audit.py) with [the proposed design](../03-security-mechanisms/REPORT.md#8-audit-integrity-and-independent-verification). The [alteration/middle-gap run](../04-validation-plan/evidence/2026-12-01-complete-demo/84-audit-tamper-disposable.txt) and the [local checkpoint run](../04-validation-plan/evidence/2026-12-01-complete-demo/86-live-audit-chain.txt) substantiate those observations. The latter uses a supplied public key and local reference. Those tests are insufficient for claims of independent canonical compatibility, truncation protection against an external latest reference, or detection of events the application never emitted.

**Daniel's decision (2026-12-01).** Accept the local detection and checkpoint signature results. The writer and verifier can agree using a formula that differs from DEC-06, so Daniel rejected using those results as proof of full conformance or independent anchoring. Report each demonstrated property within its tested scope. The later [reordering and fork fixture run](../04-validation-plan/evidence/2026-12-01-complete-demo/91-audit-reorder-fork.txt) adds local detection evidence. Independent canonical fixtures and external retention and freshness still require separate validation under T15/T16.

## Confirmation for §6

The [human review register](REPORT.md#6-human-review-register) records the decisions Daniel confirmed and their actual date. The comparison and written rationale were prepared with Codex assistance.
