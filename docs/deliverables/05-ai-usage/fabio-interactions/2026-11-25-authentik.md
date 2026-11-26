# Authentik infrastructure preparation

Date: 2026-11-25. Direct AI user: Fabio. Human review: pending review of the generated files; layout approved before implementation.

## Prompts and approval

- Fabio: "entao vamos comecar a fazer"
- The assistant prepared an English deployment proposal explaining the service layout and parameters.
- Fabio: "podes" in response to the request to validate the organization and prepare executable configuration.

## AI response and contribution

Prepared `compose.auth.yaml`, `infra/setup-auth.py`, `infra/AUTHENTIK.md` and the implementation plan. Consulted the official Authentik Compose template and resolved registry digests for Authentik 2026.8.6 and PostgreSQL 16 Alpine. The additional identity services use separate credentials, network and volumes, loopback bindings and no Docker socket. Existing application services and data were not modified.

## Actual verification and limitations

Secret generator checks passed for creation, preservation of existing files, expected lengths and independent generated values. Compose configuration validation succeeded. The local ignored environment file was created without printing secrets. The Docker engine was unavailable, preventing startup, persistence and runtime checks. Trusted TLS, institutional federation and Matilde's OIDC integration are not implemented by this increment. No commit or push was performed.

## Critical human review to record

Review the actual image choices, resource use, TLS/issuer handover and local secret protection. Record corrections and runtime results after review; do not treat the approved layout as proof that generated code is correct or that login works.

## Runtime follow-up

Fabio reported "esta iniciado" after opening Docker. The assistant started the three identity services and verified healthy states, HTTP 200 readiness and HTTP 200 initial setup. A synthetic marker survived recreation of the three identity containers; the temporary probe table was removed. Inspection confirmed identity-only network membership, loopback server bindings, no published database/worker ports and no Docker socket mount. Application PostgreSQL and MinIO remained healthy. No administrator credentials were created or requested through the chat. TLS trust, institutional federation and application login are still pending.
