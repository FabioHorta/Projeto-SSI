# Independent local development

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

```sh
python infra/check-persistence.py
```

This creates synthetic data, recreates this project's containers without deleting volumes, and checks database and S3 persistence. It briefly interrupts these local services and retains the synthetic evidence.

## Integration

Use [the proposed connection contract](../integration/INFRASTRUCTURE-CONTRACT.md). Keep development data synthetic. Restricted backend identities, file encryption, application authorisation, and audit guarantees still need implementation and integration. The MinIO source build and maintenance limitation are described in [the infrastructure README](README.md).

ngrok and an ngrok account are not needed for local development. The optional remote Compose file is separate and should not be started for this workflow.
