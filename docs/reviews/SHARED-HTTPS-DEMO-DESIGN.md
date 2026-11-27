# Shared HTTPS authentication demo — proposed deployment

Date: 2026-11-27. Fabio requested both remaining tracks, starting with the shared HTTPS demonstration. This document defines the concrete deployment to review before changing public routing. Existing source implementation and crypto integration remain uncommitted; they must be preserved.

## Goal and current evidence

Demonstrate real OIDC login through Authentik, callback `/auth/callback`, opaque session, CSRF validation and logout from the shared HTTPS origin. Existing Authentik database/server/worker were started without recreation; readiness and the admin login page respond. Provider inventory is empty. Authentik's current local TLS certificate is not trusted by Python's default trust store. No certificate check was bypassed, OAuth provider registered or public application tunnel activated.

This first deployment proves the authentication path. File upload, separate KE provisioning and live storage/KMS are subsequent steps; file endpoints remain unavailable until their dependencies are configured. A local Authentik demo account demonstrates OIDC, not actual university federation.

## Approaches

1. **Recommended: one existing public origin with a controlled reverse proxy.** Reuse the known assigned ngrok domain; route `/identity/` to Authentik and application paths to FastAPI. This avoids a new public domain/account/budget and keeps the callback on the application's origin. It requires a supported Authentik subpath setting and a tested route allowlist.
2. **Separate application and identity origins.** Cleaner origin isolation, but needs a second reachable HTTPS origin/certificate and account/domain availability not yet established. No paid domain/resource will be ordered.
3. Local-only HTTP would avoid public deployment work but does not satisfy Fabio's selected shared HTTPS demonstration.

The one-origin choice is the assistant's implementation proposal, not a claim that separate origins are insecure or that an untested route table already works.

## Concrete proposed routing

- Public origin: `https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev` (verify current account allocation before activation).
- ngrok upstream: **Perdeu-se na Cloud shared-demo ingress, `127.0.0.1:8000`**. Only this ingress is published. The existing hello-world helper remains stopped and unchanged.
- FastAPI runs behind the ingress on a separate loopback/internal listener; direct public access to its administration/debug/API documentation and database health routes is blocked.
- Authentik runs under `/identity/` using the version-supported `AUTHENTIK_WEB__PATH`. Existing database and admin credentials are retained; local admin URLs acquire the new prefix. Review/test generated links before tunnel activation.
- Application callback remains exactly `<public-origin>/auth/callback`. Proposed issuer is `<public-origin>/identity/application/o/ssi-shared-demo/`; the exact discovery value must match before configuring the backend.
- Proxy route allowlist exposes only application demo/auth routes, OAuth discovery/authorization/token/JWKS and the specific default login/consent flow APIs/static assets required by observed flows. Authentik admin UI/management routes and unrelated flows are rejected publicly. Admin access stays local.

## TLS, credentials and access

Public HTTPS terminates at ngrok, an explicit trusted intermediary. Its local agent forwards only over loopback to the ingress; this local leg is not described as end-to-end TLS. The proxy-to-Authentik leg uses a named certificate validated against a dedicated local CA; never `verify=False` or an insecure TLS flag. No system-wide trust-store changes are required. Certificate installation/configuration changes must be scoped to this demo and recorded for rollback.

Use a new OAuth confidential client with exact Strict redirect matching, Authorization Code/PKCE, RS256 and scope `openid`. Store its secret in an ignored backend-only demo file; never in source, URLs, command arguments or logs. Create only a dedicated non-admin demonstration identity if needed; do not automate public login with the existing administrator.

Use a separate demonstration PostgreSQL database/instance with synthetic data and its own generated credentials. Migrate with a separate identity, then run FastAPI with restricted table grants. Do not migrate, truncate or repurpose the project's existing database. Retain default disabled password/JWT routes and disabled file service until their own integration gates pass.

Overwrite forwarding headers at the ingress, trust only the known proxy hop, preserve exact approved Host/HTTPS origin and test forged headers. Cookies remain Secure/HttpOnly/SameSite=Lax. Proxy/backend logs must omit callback query strings, cookies, authorization values and bodies. Bound authentication bodies/rates; do not publish directories or repository files.

## Acceptance and rollback

Before public activation: source/unit checks pass; ingress routes to the intended services; invalid CA/name fails; management/debug/data-service paths are denied; exact callback/client/issuer are consistent; public Host spoofing is denied; no secret-bearing access logs are produced.

Then verify the public HTTPS origin and real login → callback → `/auth/session` → protected CSRF checks → logout. Replay of the revoked session must fail, malformed/reused state must fail, and unavailable IdP/database must not issue a session. Browser evidence and backend-only HTTP evidence are recorded separately. Actual user interaction may be needed for the browser login.

Stop only owned demo processes/tunnel/containers to roll back public access. Retain dedicated demo data by default. Restore the previous Authentik subpath/web-certificate configuration if rolling back that change; preserve existing identity data and admin credentials. Never `down -v`, prune shared resources or reset the IdP.

After this track: define/review the concrete sharing/deletion API and authenticated approval/share formats against existing decisions before implementing them. The current custom Shamir prototype is not promoted into production merely by deploying HTTPS.

## Sources and version check

- [Authentik reverse proxy](https://docs.goauthentik.io/install-config/reverse-proxy/) — headers, trusted proxy hops and TLS listeners.
- [Authentik configuration](https://docs.goauthentik.io/install-config/configuration/#authentik_web__path) — subpath support; verify behaviour against installed `2026.8.6` before changing containers.
- [ngrok agent guide](https://ngrok.com/agent-setup/prompt.md) — explicit app/upstream selection and actual endpoint verification. The ingress proxy uses the existing CLI workflow rather than embedding a second tunnel in FastAPI.

Status: explicitly approved by Fabio and implemented on 2026-11-27. The authentication-only public profile passed automated and human browser login/logout checks. See SHARED-HTTPS-DEMO-VALIDATION-2026-11-27.md for bounded evidence; file operations remain disabled.
