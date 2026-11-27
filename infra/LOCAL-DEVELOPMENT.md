# Independent local development

For the active TLS profile, follow [MinIO TLS](MINIO-TLS.md). Base-only Compose commands in this quickstart are for an independent HTTP development instance; do not run them to recreate an existing TLS deployment. Each member must generate local keys/credentials, never copy Fabio's.

Every team member can run their own PostgreSQL and MinIO instance on their own computer. It does not connect to Fábio's server, share his credentials, or synchronise his data. The shared final demo can still run on Fábio's PC.

## Requirements

- A copy of this repository.
- Docker with Compose and Linux containers (Docker Desktop on Windows/macOS, or Docker Engine with Compose on Linux).
- Python 3 for the credentials helper. Alternatively, copy `.env.example` to `.env` manually and replace both password placeholders with different random passwords.
- Internet access for the first image download and MinIO source build.

## First start

Open a terminal in the repository root:

```sh
python infra/setup-local.py
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
```

Use `python3` instead of `python` where required. The helper creates a new local `.env` with independent random passwords and preserves any existing `.env`. Do not copy Fábio's `.env`. Read your own local file to obtain the administration credentials; do not include it in Git or screenshots.

Open the MinIO console at `http://127.0.0.1:9001`. PostgreSQL is available at `127.0.0.1:55432` and the S3 API at `http://127.0.0.1:9000`. There is no application login/upload screen yet: this starts the storage infrastructure only.

If a port is occupied, change `POSTGRES_PORT`, `MINIO_API_PORT`, or `MINIO_CONSOLE_PORT` in your local `.env` to an unused port, then run the start command again. Use that port in host-side backend configuration. Container-to-container ports remain unchanged.

## Daily use

```sh
docker compose stop
docker compose start
```

`docker compose down` removes the containers but preserves the named data volumes. Run `docker compose up -d --wait` to recreate the containers. Do not remove volumes unless you intentionally want to discard local data.

Each PC has its own Docker volumes. Multiple checkouts on the same PC share the default Compose project name; if separate instances are needed on one PC, agree on different project names and ports before starting them.

## Verify storage

For a quick read-only diagnosis first, run:

```sh
python infra/check-environment.py
```

The command checks required local variables, Git ignore/tracking rules, Docker availability, Compose syntax, service health and local TCP reachability. It does not start services, recreate containers, authenticate to storage, or write test data. It does not display credentials or raw tool output.

`--timeout 2` sets the maximum seconds per TCP connection; the default is 2. Each Docker/Git subprocess has a separate fixed 15-second limit, so this is not a total execution deadline. `--help` shows usage. Results are `PASS`, `FAIL`, and `WARN`; exit code 0 means no failed checks, while 1 means at least one failed check. Invalid command-line arguments use argparse's exit code 2. Warnings explain skipped checks or limits and do not independently cause failure.

The diagnostic explicitly selects the root `compose.yaml` and `.env`, ignoring shell overrides for the required variables and `COMPOSE_*`. It targets the default local stack, not custom Compose profiles/projects. Its dotenv reader supports the generated KEY=value format and simple quotes; duplicate keys, interpolation and escape syntax are rejected rather than guessed. TCP success alone does not prove the correct service is listening or that credentials work. Git checks cover `.env` and the configured local `data/`, `uploads/`, `backups/`, and `secrets/` paths; they do not certify the entire repository/history as secret-free.

### Troubleshooting

| Diagnostic result | Action to investigate |
| --- | --- |
| Docker engine unavailable | Open Docker Desktop, select Linux containers, and check `docker info` in your own terminal. Confirm the intended context and access rights. The diagnostic does not start Docker. |
| Missing variables or unsupported .env syntax | Use `python infra/setup-local.py` if .env is absent. For an existing file, compare locally with `.env.example`; preserve real credentials and avoid posting values. The helper does not overwrite existing configuration. |
| Compose configuration fails | Run `docker compose config --quiet` locally. Inspect errors privately; do not publish secrets. |
| Service absent/stopped/unhealthy | Inspect `docker compose ps --all`. Start with the documented command when you intend to do so. Inspect logs locally if unhealthy; do not share unredacted sensitive output. |
| Local port closed | Check service state, configured port and Docker bindings. A closed port does not necessarily mean a port conflict. |
| Port conflict during startup | Inspect host listeners, choose an unused port in `.env`, then recreate services using the documented start command. Do not stop unrelated projects to free ports automatically. |
| .env/runtime paths tracked | Do not commit credentials. Review the Git index and history; adding .gitignore does not untrack existing files. Rotate any real credentials that were disclosed. |
| Ignore rule missing | Review `.gitignore` before staging local configuration or runtime data. |

The separate persistence check below deliberately creates synthetic evidence and recreates project containers:

```sh
python infra/check-persistence.py
```

This creates synthetic data, recreates this project's containers without deleting volumes, and checks database and S3 persistence. It briefly interrupts these local services and retains the synthetic evidence.

## Integration

Use [the proposed connection contract](../integration/INFRASTRUCTURE-CONTRACT.md). Keep development data synthetic. Restricted backend identities, file encryption, application authorisation, and audit guarantees still need implementation and integration. The MinIO source build and maintenance limitation are described in [the infrastructure README](README.md).

ngrok and an ngrok account are not needed for local development. The optional remote Compose file is separate and should not be started for this workflow.
