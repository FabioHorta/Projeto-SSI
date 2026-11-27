# Isolated ngrok domain check

Date: 2026-11-26. Fabio explicitly selected an isolated temporary hello-world page and configured the authtoken locally. The official Windows ngrok package was installed through Microsoft Store (package 9MVS1J51GMK6); verified CLI version 3.39.11-msix-stable.

Verified public URL: https://extraterritorial-pseudoaristocratic-janiece.ngrok-free.dev

The public response was HTTP 200 with exactly `hello world` plus newline. This is solely an endpoint/domain check, not the project application or a working OAuth callback. The CLI file upstream serves a fresh temporary directory containing only index.html. It does not serve the repository or proxy any project/infrastructure port.

```powershell
.venv/Scripts/python.exe infra/ngrok-demo.py status
.venv/Scripts/python.exe infra/ngrok-demo.py stop
```

To restart the same isolated check:

```powershell
.venv/Scripts/python.exe infra/ngrok-demo.py start
```

The worker/agent are background processes without visible windows. Stop uses a worker signal and its owned child process handle, not a broad kill of all ngrok processes. The public endpoint only works while that process runs; an assigned account domain can remain allocated when offline. The free-plan browser warning may appear on first visit. The automated verification used ngrok-skip-browser-warning and compared the actual response bytes, not only a status code.

Secrets: .env.ngrok holds the user-supplied NGROK_AUTHTOKEN and is ignored by Git. Never paste its value. Only the ngrok child environment receives it, never command arguments. Logs are redacted before writing under ignored .tools/ngrok-demo; state/config contain no authtoken. The localhost inspection API uses its own ephemeral loopback port. No global authtoken config was written.

Next integration: replace the temporary upstream only after the real entry point/authentication is verified and its exact target approved. Register exact /auth/callback URIs in the correct Authentik environment; account for the IdP's own browser/backend reachability. Do not switch the tunnel to PostgreSQL, MinIO, OpenBao or Docker. No new paid domain/cloud endpoint was requested.

Sources: [official coding-agent guide](https://ngrok.com/agent-setup/prompt.md), [official Windows installation](https://ngrok.com/download/windows).


## Current shared authentication demo ? 2026-11-27

The separate shared HTTPS profile is now configured and running. Earlier hello-world/unconfigured descriptions above concern the earlier setup. Use [SHARED-HTTPS-DEMO.md](SHARED-HTTPS-DEMO.md) for current lifecycle, identity prefix, restrictions and validation scope.
