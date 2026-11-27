# Authentik deployment proposal

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Owner: Fabio. Status: configuration proposal; not deployed.

## First increment

Prepare a local Authentik identity provider for Matilde's OIDC integration. This does not itself implement institutional federation or the application's login callback. Registering a local test identity is not evidence of institutional SSO.

The accepted baseline requires parameter review before deployment. Keep the existing application PostgreSQL and MinIO data unchanged.

## Proposed layout

Use an optional `compose.auth.yaml` file alongside `compose.yaml`, with Authentik server, worker and a dedicated PostgreSQL service. This uses more memory than sharing PostgreSQL, but separates identity data, credentials and migrations. Do not mount the Docker socket; automatic outpost management is unnecessary for this OIDC increment.

| Parameter or resource | Proposed value | Purpose |
| --- | --- | --- |
| `AUTHENTIK_IMAGE` | Explicit stable patch tag and verified digest, still to be selected | Use the same tested image for server and worker; never silently use latest |
| Identity database image | Supported pinned PostgreSQL release, compatibility review pending | Follow the selected Authentik release's requirements |
| `AUTHENTIK_DB_NAME` | `authentik` | Separate identity database |
| `AUTHENTIK_DB_USER` | `authentik` | Dedicated database role, no application database access |
| `AUTHENTIK_DB_PASSWORD` | Independently generated local secret | Authenticate to the identity database; never reuse the application password |
| `AUTHENTIK_SECRET_KEY` | Independently generated local secret | Authentik internal cryptographic secret; persist securely across restarts |
| Local HTTP binding | `127.0.0.1:19000:9000` | Local bootstrap/diagnosis; avoids MinIO's port 9000; not the final browser login deployment |
| Local HTTPS binding | `127.0.0.1:19443:9443` | Proposed local TLS endpoint; certificate trust must be configured and tested |
| Identity network | Separate Compose bridge | Only identity services participate initially; do not attach the application database |
| Identity database volume | Dedicated named volume | Preserve accounts and configuration during container recreation |
| Database host ports | None | The identity database is reachable only by its containers |
| Restart policy | `unless-stopped` | Restart after failures/host restart, except when explicitly stopped |
| Docker socket | No mount | Prevent this deployment from gaining Docker daemon control |

No real secrets belong in the example environment file, this document or test output. Existing secrets must not be overwritten. Bindings and certificate configuration remain subject to validation; do not publish the administration endpoint through ngrok.

## Handover to Matilde

Update 2026-11-25: Fabio confirmed `GET /auth/callback`. It supersedes the previous proposed `/auth/oidc/callback` name. The complete redirect URI still requires the approved application HTTPS origin; no provider registration or implemented route is implied by recording the path.

Agree on the browser-reachable HTTPS issuer, discovery URL, exact callback URL, client ID, client authentication method and Code + PKCE settings before configuring the provider. The backend must be able to reach and validate the same issuer. Do not invent a callback path or copy a client secret into the frontend. An actual institutional upstream requires its own access and configuration.

## Acceptance checks after approval

1. Validate the combined Compose configuration without printing resolved secrets.
2. Start only the identity services and verify readiness.
3. Confirm no identity database host port or Docker socket is exposed.
4. Confirm the discovery document uses the agreed issuer and trusted TLS.
5. Recreate identity containers without deleting volumes; verify configuration persists.
6. Have Matilde demonstrate a real OIDC round trip, with invalid state/nonce/PKCE rejected.
7. Verify another member can reproduce setup with independent secrets.

On 2026-11-25, the Docker CLI could not reach its engine in this session and also reported denied access to its user configuration. No startup or runtime checks have passed. The proposed host ports have not been established as available by a successful complete validation.

## Sources and remaining review

- [Official Docker Compose installation](https://docs.goauthentik.io/install-config/install/docker-compose/)
- [Official Compose template](https://docs.goauthentik.io/compose.yml)
- [Accepted baseline](../../architecture/DECISIONS.md)
- [Fabio's objectives](OBJECTIVES-BY-NEXT-SPRINT.md)

Confirm the exact stable release, official template, compatible database version and image digests before creating executable configuration. The template URL could not be read through the web tool because its YAML content type was unsupported. No release number or digest is asserted here.
