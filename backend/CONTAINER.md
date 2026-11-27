# Backend container preparation

Owner: Fabio. Prepared on 2026-11-26; image not built and backend not started. This packages the existing application after reviewed source integration; it does not implement missing authentication, crypto, persistence or audit.

## Delivered files

- Dockerfile: pinned Python 3.12 base, Matilde's requirements plus requirements-storage.txt, root-owned non-writable application files and UID/GID 10001.
- .dockerignore: deny-by-default context; only requirements, Python application source and the startup guard are included. No tests, local environments, private certificates or repository-root secrets are copied.
- ../compose.backend.yaml: explicit backend profile, localhost port 8000, read-only filesystem, limited /tmp, dropped capabilities, no-new-privileges, 512 MiB/one CPU/128 PID limits.
- scripts/container_guard.py: source/runtime/Settings prerequisites; no new FastAPI app, Settings class, DB engine, migrations or development sessions.
- container.env.example: template only, not actual credentials. No runtime file was generated in this stage.

## Current blockers

The local workspace lacks Matilde's main.py, config.py, db.py, models.py, authentication modules and requirements.txt. The remote backend branch contains them, but importing/reviewing them remains a separate integration action. The Docker build deliberately cannot substitute an empty or different app.

Even once those files are integrated, Matilde's current Settings lacks the agreed service fields. The startup guard requires the existing Settings instance to consume values matching the runtime configuration before executing Uvicorn. File presence and Settings agreement are prerequisites, not proof that a concrete FileService or secure login is connected.

## Configuration handover to Matilde

Keep the current Settings and database engine. Integrate these fields and factory calls in the shared implementation:

| Fields | Container values/source |
| --- | --- |
| postgres_host / postgres_port | postgres / 5432 |
| postgres_db / postgres_user / postgres_password | Existing restricted runtime DB name, cloud_app and password from the mounted file |
| jwt_secret_key | Required by current prototype Settings; protected mounted value. No approval to expose password/JWT prototype publicly |
| public_origin | http://localhost:8000 for this local-only stage; Secure-cookie browser limitations remain |
| minio_endpoint / minio_bucket | https://minio:9000 / cloud-ciphertext |
| minio_access_key / minio_secret_key | cloud_app_storage and existing restricted secret from the mounted file |
| minio_ca_bundle | /run/ca/minio.pem |
| kms_endpoint / kms_ca_file | https://openbao:8200 / /run/ca/openbao.pem |
| kms_runtime_profile | /run/secrets/kms-runtime.json; runtime AppRole only |

Use SecretStr where appropriate, explicitly unwrap credentials only for the SDK, and do not log them. The profile is parsed/checked by the guard, but successful AppRole login and actual server policy are checked by the real adapter later; a label in a JSON file is not authorization proof.

The existing runtime file .env.backend contains host endpoints and is not suitable unchanged inside a container. After separate authorization, prepare secrets/backend/runtime.env using the six fields in container.env.example and the existing restricted credentials. The simple parser accepts unquoted KEY=value, comments and blank lines; duplicates, unknown fields, placeholders, oversized inputs and control characters are rejected. It does not execute shell syntax. Do not use root .env values. Restrict the directory ACL and verify UID 10001 readability before eventual activation.

The four mounts contain only backend runtime settings, public MinIO/OpenBao CAs and the runtime AppRole profile. Server private keys, CA signing keys, provisioner identity, recovery shares, root tokens and Docker socket are not mounted. A host/Docker administrator remains trusted.

## Commands and scope

Offline checks, from backend/:

```powershell
python -m unittest discover -s tests -p test_container_guard.py
python scripts/container_guard.py --source-only
```

The second command currently exits 1 with a generic BLOCKED message because combined source is missing. That is expected, not a completed startup test.

Compose includes compose.yaml, compose.storage-tls.yaml, compose.kms.yaml and compose.backend.yaml, with --profile backend. Configuration was validated using .env.example placeholders, without image builds or service operations. Do not start/build until the source, Settings and runtime credentials/mounts have been reviewed. Do not use --remove-orphans or down -v.

Uvicorn will use one worker, four concurrent requests, no reload, disabled proxy-header interpretation and no access log. The / healthcheck establishes liveness only, not database/storage/KMS readiness. Limits require measurement when a real image can run. Generic redaction covers guard/config-import failures; after exec, application import/lifespan/error logs belong to Uvicorn/the app and still require secret-leak review.

## Remaining shared integration

- Matilde: integrate source/dependencies/settings, router registration, OIDC and agreed migrations; never replace her shared modules from infrastructure code.
- Fabio: eventually build/test the actual image and runtime mounts after approval; concrete file service, durable retries and storage/KMS wiring.
- Alessandra: cryptographic verification and trusted-key interface; Dani: durable audit; Benedita: normative contract/policy review; Chloe: real authenticated API/crypto UI.

No actual image startup, container secret readability, connectivity, proxy behavior, migrations or end-to-end upload has been verified by this preparation. The focused read-only AI source review found no critical/important defects; it was not a human review and could not independently execute tests in its environment.
