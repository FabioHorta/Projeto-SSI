# Direct sharing and application cleanup — 2026-12-01

**AI user:** Fábio. **Tool:** Codex.

**Requests:** add direct sharing; then organize the entire application, removing ambiguous, duplicated and dead code. Fábio clarified that “para tudo” meant the whole application, not stopping work, and selected both optional comment and test cleanup.

**Implemented:** direct-sharing UI with institutional usernames/pseudonyms, independently decryptable RSA-OAEP recipient envelopes, signed direct policy verification and requested-file binding. Shared preparation and activation polling cover both direct and collective uploads. Session expiry/logout invalidate unlocked keys and ephemeral opening requests. Backend upload HTTP support and workload configuration were separated from callers. Integration browser setup was consolidated, deletion evidence now distinguishes absence from service failures, and failed teardown preserves credentials. Active READMEs were corrected.

**Review decisions:** preserved documented teaching crypto/prototype code, migration history, anonymous-model compatibility imports, the frozen locking API and stricter container credential checks. Removed test-only wrappers, a random-nonzero test that did not establish confidentiality, redundant comments and an unused handwritten proxy-policy model.

**Verification:** 422 backend tests plus 25 subtests; 93 frontend tests; 78 infrastructure tests; four deletion-evidence/teardown tests; 25 security-helper tests ran, with five local-environment checks skipped. ESLint, Ruff, source syntax checks, crypto contract gate and its six regression fixtures passed. Actual direct-sharing Web Crypto output was validated by Python schemas and production signature verification. Independent AI review identified a missing requested-file binding, which was fixed and regression-tested.

**Deployment:** updated the existing isolated demo backend, workers and ingress without resetting accounts or data; confirmed the public page, new static modules and unauthenticated-session denial through ngrok. No complete new live multi-browser direct-sharing scenario was executed.

**Human review:** still required from the responsible teammates for UI, cryptography, backend, infrastructure and security evidence. AI reviews and passing tests do not represent human sign-off.
