# Local Authentik infrastructure

Status: local startup, HTTP readiness and database persistence verified on 2026-11-25. Administrator setup was subsequently completed in this session; trusted identity-provider TLS/reachability and application OIDC integration remain pending. Use [OPERATIONS.md](OPERATIONS.md) for routine commands and the complete TLS-preserving Compose selection. Initial-setup instructions below are historical, not a request to recreate the administrator.

## Prepare and validate

Run from the repository root with Python 3 and Docker Compose v2:

```powershell
python infra/setup-auth.py
docker compose --env-file .env --env-file .env.auth -f compose.yaml -f compose.auth.yaml config --quiet
```

The generator uses exclusive file creation and preserves an existing `.env.auth`. Each member generates independent secrets. `.env.auth` is ignored by Git. Protect it with your local account permissions: Unix chmod is not a complete Windows ACL configuration. Never paste resolved Compose configuration, secrets or live sessions into issues or AI logs.

## Start the identity services

```powershell
docker compose --env-file .env --env-file .env.auth -f compose.yaml -f compose.auth.yaml up -d --wait authentik-db authentik-server authentik-worker
docker compose --env-file .env --env-file .env.auth -f compose.yaml -f compose.auth.yaml ps
```

Open `http://localhost:19000/if/flow/initial-setup/` locally, including the trailing slash. Set a unique administrator password; no bootstrap password is committed. This is local bootstrap, not the final HTTPS OIDC deployment. Port 19443 exposes Authentik TLS locally, but certificate trust still needs configuration and testing. Do not disable TLS verification to integrate the backend.

## Parameter reference

| Setting | Meaning |
| --- | --- |
| Authentik `2026.8.6` and digest | Server and worker use the same immutable image, resolved from the official template on 2026-11-25 |
| PostgreSQL `16-alpine` and digest | Identity database only; digest fixes the selected image despite the moving tag |
| `AUTHENTIK_DB_PASSWORD` | Independent 32-random-byte hex password for the identity database |
| `AUTHENTIK_SECRET_KEY` | Independent 60-random-byte hex Authentik internal secret; preserve across restarts |
| Database name/user `authentik` | Constants shared by the three identity services; this bootstrap role administers only its dedicated database cluster, not the application cluster |
| `identity` bridge | Separates identity services from the application's storage network; not an internet egress firewall |
| `19000:9000`, `19443:9443` | HTTP/HTTPS mappings bound to loopback only; no database host port |
| `512mb` shared memory | Same shared-memory allocation as the vendor template |
| `service_healthy` | Start server/worker after the database readiness check succeeds |
| Named volumes | Persist identity database and Authentik data across container recreation |

No whole-repository env_file is passed to containers. Only required identity secrets/settings enter their environments. No Docker socket, root worker override, outpost automation or public ngrok route is configured. Credentials remain visible to a host/Docker administrator.

## Validation and handover

Callback path confirmed by Fabio on 2026-11-25: `GET /auth/callback`. This supersedes the earlier proposed `/auth/oidc/callback` path. The exact redirect URI is `<approved application HTTPS origin>/auth/callback`; that origin remains pending, so this is a template, not a URI to register literally. Matilde owns implementing the route. Use the same exact complete URI in Authentik registration and the backend OIDC flow; do not introduce a wildcard or assume that confirming the path configures the provider.

Update 2026-11-26: shared origin is https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev and exact shared callback ends /auth/callback. Matilde also requested http://localhost:8000/auth/callback for local development; validation of that Strict-mode URI succeeded against the installed serializer. Neither URI has been registered by this validation. The public URL currently serves only the isolated ngrok readiness page, not FastAPI or the IdP; its callback is not functional yet. Review IdP reachability, issuer, client registration and Secure-cookie browser behavior before login testing.

Check database and Authentik readiness, initial setup, and persistence after recreating the identity services without removing volumes. `--wait` is not proof of OIDC correctness. Agree with Matilde on trusted HTTPS issuer, discovery URL, exact redirect URI, client configuration and PKCE before testing the application. Institutional federation requires configuring an actual upstream identity source; local accounts alone do not satisfy that objective.

Stop only the added services with `docker compose --env-file .env --env-file .env.auth -f compose.yaml -f compose.auth.yaml stop authentik-server authentik-worker authentik-db`. Do not use `down -v`: that deletes persistent volumes, including application volumes in the combined project. Changing the password file does not change credentials inside an already initialized PostgreSQL volume.

Official sources: [Compose installation](https://docs.goauthentik.io/install-config/install/docker-compose/), [vendor template](https://docs.goauthentik.io/compose.yml). Differences from the template: dedicated names/network, loopback ports, explicit environment mapping, named data volume, no socket/root override, and image digests. Custom templates/certificate import directories are not provisioned in this increment.


## Current shared authentication demo ? 2026-11-27

The separate shared HTTPS profile is now configured and running. Earlier hello-world/unconfigured descriptions above concern the earlier setup. Use [SHARED-HTTPS-DEMO.md](SHARED-HTTPS-DEMO.md) for current lifecycle, identity prefix, restrictions and validation scope.
