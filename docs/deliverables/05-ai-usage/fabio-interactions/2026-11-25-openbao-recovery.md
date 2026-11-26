# Authenticated recovery implementation

Date: 2026-11-25. Direct AI user: Fabio. Human implementation review: pending. Prompt: "okay se isso for a minha parte podes implementar".

Explained the separate recovery identity, hard 10-minute token limit, protected nonexpiring entry credential/manual rotation tradeoff and continued two-share requirement before activation. Added a dedicated AppRole/policy and operator recovery script, manual hidden share input and custody documentation. No automatic assignment, messaging or removal of staging shares.

Fourteen combined offline tests passed after initial failing tests and regression checks. Live restricted login passed its policy/TTL checks, direct root-token creation/policy/Transit access were denied, and a complete two-share root ceremony succeeded. One share was insufficient. The first attempt found the installed API wraps fields in data; corrected this with a regression test and canceled only the zero-share attempt. Temporary root and session tokens were revoked after verification. No root material was displayed in chat/logs.

Bootstrap-root retirement was prepared and attempted through the approved execution tool. Automatic approval review rejected it as irreversible/high-impact without explicit approval to execute now. The action did not run and no workaround was attempted. Bootstrap root remains active in its protected file. Post-retirement testing/file removal and independent custody remain pending. No commit/push was performed.

Review AppRole lifetime/rotation, recovery privilege scope, trust in the operator host and real share handover. A locally held quorum is not independent custody; no production deletion/recovery guarantee is claimed. References: https://openbao.org/docs/api/auth/approle/ and https://openbao.org/docs/api/system/generate-root-token/ .

## Explicit authorization and bootstrap retirement

Fabio subsequently instructed "podes e manda me a msg para mandar para a matilde e para a beni" after the assistant explained the revocation and asked for explicit approval. With that authorization, first re-verified recovery, then revoked bootstrap root, confirmed its rejection with HTTP 403, re-tested recovery without reading bootstrap credentials and immediately revoked the recovered temporary root/session tokens. Removed only the revoked bootstrap file. No workaround of the earlier rejection was used. Shared no secrets and sent no external messages; prepared English drafts for Fabio to send. Independent custody still requires actual team assignment/handover.
