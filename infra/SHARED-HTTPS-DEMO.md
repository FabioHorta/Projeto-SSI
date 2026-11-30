# Shared HTTPS authentication demo

Status: working authentication demonstration, validated on 2026-11-27. File upload, sharing and deletion are not exposed by this profile.

Public origin: https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev

Callback: `/auth/callback`. Dedicated confidential client/application: `ssi-shared-demo`. Issuer: public origin followed by `/identity/application/o/ssi-shared-demo/`.

## Isolation and access

Only `127.0.0.1:8000` is published by the dedicated ingress. PostgreSQL has no host port. The demo uses its own database/volume, migration identity and restricted runtime role. Existing project data is preserved. The original project PostgreSQL, MinIO and OpenBao are not started by this profile.

Use the dedicated non-admin `ssi-demo-user` account. Its password stays in ignored `secrets/shared-demo/account.json`; never paste it into chat, commits or reports. `akadmin` is intentionally denied access to this application. Local administration remains at `http://localhost:19000/identity/if/admin/`.

Ngrok terminates public TLS; Nginx validates the local Authentik upstream certificate against a dedicated CA. A mandatory ngrok traffic policy replaces caller-supplied client IP headers. The backend trusts only the inspected ingress address, never arbitrary forwarded headers. Public administration, API documentation and file routes are denied. Session cookies are Secure/HttpOnly; the IdP CSRF cookie remains script-readable and Secure.

## Operation

Run from the repository root with the project Python environment and Docker Desktop available:

```powershell
python infra/shared-demo.py prepare --origin https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev
python infra/shared-demo.py private-start
python infra/shared-demo.py probe
python infra/shared-demo.py start
python infra/shared-demo.py status
```

`prepare` creates protected local material and refuses an incompatible existing origin. `private-start` builds the dedicated image, migrates only the separate demo database, creates or verifies named identity resources, and refreshes exact proxy addresses. It does not overwrite existing account/client passwords. `probe` checks private routes and certificate verification. `start` requires the owned agent to confirm the exact origin and pass public route checks; failed/interrupted startup requests shutdown of its owned tunnel. `status` checks live ownership telemetry and public routes.

Store the ngrok token only in ignored `.env.ngrok`. Private settings and certificates stay under ignored `secrets/shared-demo/`. Do not print resolved Compose configuration or secret files. Python dependencies are listed in `backend/requirements.txt`; the Docker image installs the pinned application dependencies.

```powershell
python infra/shared-demo.py login-test
python infra/shared-demo.py stop
python infra/shared-demo.py rollback
```

`login-test` uses the dedicated account for a real HTTP OIDC/session/CSRF/logout test. `stop` stops only owned demo processes/services and preserves persistent data. `rollback` additionally restores the recorded previous identity certificate/prefix configuration, guarded against unexpected ownership changes. Rollback logic has unit coverage; live rollback has not been exercised while the demonstration is in use.

`security-test --no-human-testers` resets rate budgets and must only run before inviting people; it is deliberately opt-in. Do not use it against an active shared session.

Optional isolated browser verification: install the reviewed Playwright test dependency and Chromium in ignored `.tools/browser-tests`, then run `node infra/shared-demo/browser-smoke.cjs`. This uses a new browser context, not an operator browser profile, and reports only booleans/failed paths. Generated screenshots remain ignored.

## Limits

One demo per PC: Compose/image names are fixed. Refresh proxy addresses through `private-start` after recreating ingress. Certificate expiry requires explicit renewal; preparation does not silently rotate credentials. Normal shutdown owns only its own child process; forcibly killing the supervisor can leave an agent requiring operator inspection. There is no institutional identity federation or file integration in this public profile. External ngrok infrastructure and the host administrator remain trust boundaries. Keep all demo data synthetic.
