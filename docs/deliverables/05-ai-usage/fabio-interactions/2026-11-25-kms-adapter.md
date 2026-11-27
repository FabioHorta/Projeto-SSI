# Restricted backend KMS adapter

Date: 2026-11-25. Direct AI user: Fabio. Human implementation review: pending. Prompt: "podes fazer", following the proposal to implement kms.py.

Explained that the module would wrap/unwrap only 384-byte RSA-encrypted material, with explicit TLS/runtime credentials and no administrative methods. Implemented backend/app/kms.py with standard-library HTTPS, UUID-derived per-file key names, strict wrapper bounds/base64 validation, no automatic retries/proxies/redirects and safe bounded service responses. Did not modify Matilde's settings or introduce another configuration class. Root retirement remained outside this request.

Tests initially failed before the module existed. Added isolated tests for input boundaries, transport settings, closed/bounded responses, upstream errors and invalid envelopes. An additional regression reproduced an HTTP-error cleanup OSError leaking details; it was sanitized before final checks.

The actual module ran in a digest-pinned non-root temporary Python container on the internal KMS network, with only public CA/code/test mounts and a scoped token through binary stdin. Round trip preserved the random 384-byte synthetic RSA-sized blob; wrong-file and tampered envelopes were rejected; destruction of the synthetic KE made the retained envelope unusable. Synthetic keys/policy/token were removed. Operator root was used only outside the adapter for synthetic setup/cleanup; it was not changed or passed to the backend client.

Limitations: the random test blob is not real RSA/AES browser encryption. Real runtime credential issuance/rotation, per-file KE provisioning and API authorization/persistence/audit/activation remain to integrate with the team. Independent custody is not established and the existing bootstrap-root revocation approval block is unchanged. No commit/push was performed. See backend/KMS.md for parameters and integration duties.

Primary reference: https://openbao.org/docs/api/secret/transit/ .

Final verification: 11 KMS unit tests, 14 storage unit tests, repeated live KMS integration, dependency consistency and whitespace checks passed. Synthetic resources were removed and no bootstrap-root revocation was attempted.
