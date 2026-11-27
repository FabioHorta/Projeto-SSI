# Shared HTTPS Demo Implementation Plan

> Execute with superpowers:executing-plans inline, with one fresh whole-change security review before public activation. No commits/pushes without a separate user instruction.

**Goal:** Verify the actual shared HTTPS OIDC/session/CSRF/logout path, then prepare the separate sharing/deletion implementation track.

**Architecture:** Dedicated demo PostgreSQL, restricted FastAPI auth-only runtime and loopback ingress; reuse existing Authentik with `/identity/`, a dedicated client and a verified localhost TLS certificate. Existing ngrok CLI publishes only ingress `127.0.0.1:8000` after private readiness/security checks. Preserve existing project databases, source changes and credentials.

**Tech stack:** Existing pinned FastAPI/Python/PostgreSQL/Authlib, nginx reverse proxy with an immutable image, Authentik 2026.8.6 and existing ngrok CLI.

**Spec:** [Approved design](SHARED-HTTPS-DEMO-DESIGN.md), explicitly approved by Fabio in chat on 2026-11-27.

## Constraints and rulings

- Never turn off TLS verification, expose data services, log callback queries/tokens, select root/admin `.env` for the backend or use administrator credentials for demo login.
- The dedicated auth-only demo container has its own strict entrypoint; it does not weaken the existing full file-service guard or pretend absent MinIO/KMS are configured. File/password prototype flags are false.
- Demonstration database/role/user/client/certificate names are explicit and collision checks preserve existing resources. Persist generated credentials only in protected ignored files; pass management payloads through stdin.
- Public IdP flow/static allowlist is derived from the installed default flows. Deny unrelated identity management paths and public backend `/docs`, `/openapi.json`, `/health/db`.
- Use an explicitly scoped local CA for proxy-to-Authentik validation, not system-wide trust changes. ngrok remains a declared TLS-termination intermediary with a loopback-only local ingress leg.

## Task 1 — Isolated ingress/runtime source

- [ ] Add failing synthetic tests in `infra/test_shared_demo.py` for exact HTTPS origins, public route/header policy, secret isolation and demo topology.
- [ ] Add `infra/shared_demo_config.py`, `infra/shared-demo/nginx.conf.template`, minimal auth UI/static JS, `compose.shared-demo.yaml` and `backend/scripts/shared_demo_guard.py` with focused guard tests. No generic directory serving/proxying.
- [ ] Run tests red/green; configured lint/static/source checks pass. Test encoded management paths and unexpected Hosts as denied.

## Task 2 — Reversible preparation and setup

- [ ] Add `infra/shared-demo.py` orchestration and narrow helper modules for protected settings/certificates/IdP provisioning. Test exclusive creation/collisions, redacted failures, owned-resource cleanup and state handling with synthetic fixtures first.
- [ ] Inspect installed serializer/config/flow fields without secrets; validate prefix support. Build immutable demo images and run the isolated PostgreSQL migration/grants.
- [ ] Prepare a dedicated valid localhost certificate; create only the named OAuth client/non-admin demo identity and set the scoped certificate/prefix, recording previous public config IDs for rollback. No account resets or existing key replacements.
- [ ] Start private ingress/backend and test certificate validation, denied paths/Hosts/headers and discovery/client callback consistency.

## Task 3 — Publish, exercise and document

- [ ] Fresh independent read-only review; fix important findings with regressions.
- [ ] Start only the owned ngrok process to the approved ingress; verify actual public HTTPS origin/discovery/denied routes, not just process readiness.
- [ ] Exercise real code exchange/session/CSRF/logout and replay negatives. Distinguish browser evidence from HTTP-only and local-account OIDC from institutional federation.
- [ ] Document exact operator start/status/stop/rollback, test results and AI record; copy reviewed source to main after checking the protected snapshot. Keep live credentials/test data private.
- [ ] Continue with a concrete sharing/deletion design and authenticated approval formats; do not expose the custom Shamir prototype as a completed production feature.

## Review focus

URL/path decoding must not bypass management denial; upstream redirects must not leak internal names; frontend/proxy must not cache sensitive responses; inherited environment variables must not inject admin credentials; failed setup must preserve previous IdP settings and never report false readiness. Pin each relevant failure in synthetic tests and live private probes before publication.
