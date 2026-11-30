# Remote access preparation

Status: preparation only. No public tunnel is running and the application entry point does not exist yet.

## Intended route

Team browser -> ngrok HTTPS endpoint -> ngrok agent on Fábio's PC -> integrated application entry point (proposed port 8080) -> backend -> PostgreSQL / MinIO.

Only Fábio runs the shared infrastructure. Other team members do not need Docker to use the shared demo through their browsers. The ngrok agent will run in Docker, so a separate Windows installation is unnecessary.

PostgreSQL port 55432, MinIO API port 9000, MinIO console port 9001, and the Docker engine are not tunnel targets. Keep them local.

## What is still needed

1. Fábio's ngrok account and agent authtoken. Keep the token in local configuration; never paste it into shared documentation or commit it.
2. A functioning application entry point agreed with Matilde and Chloe, serving frontend and API under the same public origin where possible.
3. Tested application authentication and access control. HTTPS at ngrok does not implement application authorisation, storage encryption, anonymous-user traceability, or immutable auditing.
4. Application configuration for the final public URL, trusted proxy handling, cookies, and authentication callback URLs, where applicable. Do not blindly trust forwarded headers from arbitrary clients.

## Prepared agent

The earlier standalone ngrok agent (`compose.remote.yaml`, `infra/ngrok-demo.py`) was removed 2026-11-30; see Git history before `chore/compose-consolidation`. Remote access for the demonstration is the scoped tunnel managed by `infra/shared-demo.py` (login only); the file demonstration is local at `https://localhost:18443`.

## Validation before a demonstration

- Verify application access locally, then through the HTTPS URL.
- Check that unauthenticated and unauthorised requests are rejected according to the application requirements.
- Verify frontend API calls and login redirects use the intended public origin.
- Confirm that database and storage administration interfaces are not exposed by the application route.
- Stop the agent and confirm the public endpoint no longer reaches the application.

References: [official Docker agent instructions](https://ngrok.com/download/docker), [agent CLI](https://ngrok.com/docs/gateway/agent/cli), [authentication policies](https://ngrok.com/docs/gateway/traffic-policy/examples/add-authentication).
