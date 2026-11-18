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

The optional `compose.remote.yaml` file defines only the ngrok agent; the normal `docker compose up -d` does not start it. It forwards to `host.docker.internal`, which refers to the Windows host from Docker Desktop containers. Confirm that the integrated app is reachable on that address before enabling the tunnel; a host application listening only on loopback may need a different container/network arrangement.

After the application is ready, set `NGROK_AUTHTOKEN` in the local `.env` and set `DEMO_HTTP_PORT` to its agreed port. Then run from the repository root:

```powershell
docker compose -f compose.remote.yaml config --quiet
docker compose -f compose.remote.yaml up -d
docker compose -f compose.remote.yaml logs --tail 30 ngrok
```

Use the HTTPS forwarding address reported by the agent. Access and URL availability depend on the account's current plan. Share the address with the team only for the intended demo session.

Stop remote access after the session:

```powershell
docker compose -f compose.remote.yaml down
```

This separate Compose project does not stop the storage services. No autostart or Windows service is configured for ngrok. The agent's local inspection interface is not published to the host.

## Validation before a demonstration

- Verify application access locally, then through the HTTPS URL.
- Check that unauthenticated and unauthorised requests are rejected according to the application requirements.
- Verify frontend API calls and login redirects use the intended public origin.
- Confirm that database and storage administration interfaces are not exposed by the application route.
- Stop the agent and confirm the public endpoint no longer reaches the application.

References: [official Docker agent instructions](https://ngrok.com/download/docker), [agent CLI](https://ngrok.com/docs/gateway/agent/cli), [authentication policies](https://ngrok.com/docs/gateway/traffic-policy/examples/add-authentication).
