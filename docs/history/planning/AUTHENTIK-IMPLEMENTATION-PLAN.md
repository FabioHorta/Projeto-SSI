# Authentik implementation plan

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Approved layout: [deployment proposal](AUTHENTIK-DEPLOYMENT-PROPOSAL.md). Implement in the current workspace; do not commit or publish automatically.

- [x] Read vendor template and resolve official Authentik/PostgreSQL image digests.
- [x] Add optional compose.auth.yaml, dedicated identity database/network/volumes and loopback ports.
- [x] Add exclusive local secret generator and English operator instructions.
- [x] Validate configuration and secret generator preservation/independence without displaying secrets.
- [x] Start and verify services when Docker is accessible; record actual results separately from configuration validation.
- [ ] Complete trusted TLS and OIDC handover with Matilde; not implied by service startup.

Review focus: preserve existing secrets/data, avoid Docker socket and application credentials, prevent external database exposure, pin images, and do not mistake local bootstrap for institutional SSO.

Validation 2026-11-25: generator checks passed for exclusive creation, preservation, lengths and independent environments. Local `.env.auth` was generated without printing values and is covered by `.env.*` ignore rules. Compose configuration validation succeeded. Docker engine connection failed, so no containers were started and no runtime readiness, persistence or login result is claimed.

Follow-up on 2026-11-25 after Fabio started Docker: all three identity services became healthy; readiness and initial-setup HTTP endpoints returned 200. A synthetic database marker survived force-recreation of the three identity containers with their volumes preserved; the probe table was then removed. All three services use only the identity network; the database and worker have no published ports, server ports bind only to 127.0.0.1, and no Docker socket is mounted. Existing application PostgreSQL and MinIO remained healthy. Administrator setup, trusted TLS, institutional federation and application OIDC remain pending.
