# OpenBao implementation plan

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Spec: [approved deployment parameters](OPENBAO-DEPLOYMENT-PROPOSAL.md). Fabio approved implementation with "podes". Implement locally without commits or publishing.

- [x] Add optional compose.kms.yaml and explicit Raft/TLS configuration; no application/identity service changes.
- [x] Add protected exclusive local certificate generation and offline tests for SANs, overwrite refusal and exact policy scope.
- [x] Add operator commands for status, controlled initialization, local demonstration unseal and synthetic verification; never print credentials or mount operator material into the service.
- [x] Validate Compose, initialize 3 shares/threshold 2 and keep separate protected ignored files; explicitly record that local custody is not independent custody.
- [x] Test trusted TLS, rejected wrong CA/name, short-lived no-default-policy identities, denied administration and definitive synthetic-key deletion.
- [x] Recreate only OpenBao with its volume; prove sealed state, threshold and persistence; finish unsealed and remove synthetic keys/policies/tokens.
- [x] Review authenticated administrative recovery and then revoke the operator-only bootstrap root; deprecated unauthenticated recovery endpoints remain disabled by default.
- [x] Record results, custody obligations and remaining backend integration in infra/OPENBAO.md.

Review focus: do not overwrite initialization material; reserve output before the irreversible init call; read-only mounts expose only server TLS material/config; exact deletion paths avoid soft-delete ACL grants; TLS validation is never disabled; retain old synthetic ciphertext to test destroyed keys after restart. No automatic KMS snapshots or real-file deletion.

Progress 2026-11-25: Compose/HCL, TLS/operator tooling and guide prepared. Four offline tests pass. Server starts non-root after a networkless ownership helper fixes the dedicated new Raft volume. Trusted container TLS passes and wrong hostname/CA fail. Service remains sealed/uninitialized: no shares, root token or Transit keys yet. Docker Desktop did not publish the host API with internal=true; waiting for Fabio's explicit network decision. Initialization, live policy/deletion/persistence tests and root recovery/revocation are still pending. See infra/OPENBAO.md.

Later result, superseding that intermediate progress: Fabio chose to retain isolation. Host ports were removed and the operator client moved to an ephemeral hardened container with only public CA access and secrets through stdin. Seven offline tests and live TLS/policy/deletion/restart tests passed. A cleanup regression (deleting a key already gone returned 400) was reproduced in an offline test and corrected by reading existence first. Synthetic resources were removed. The service is initialized/unsealed and healthy; root recovery/revocation and independent custody remain explicitly pending.

Final update 2026-11-25, superseding the earlier recovery status: after explicit authorization, bootstrap root revocation and recovery without it passed. Temporary root/session tokens were revoked and the revoked bootstrap file removed. Independent share custody remains a human handover task.
