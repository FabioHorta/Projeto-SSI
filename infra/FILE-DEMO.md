# Isolated owner-only file demo

Owner: Fábio. Status, 2026-11-27: running locally and verified through `https://localhost:18443` (upload pending → provisioned → active, byte-identical download, deletion to `DELETED` by the worker). Not public.

## What it is

A separate Compose project (`perdeu-se-file-demo`, [compose.file-demo.yaml](../compose.file-demo.yaml)) with its own volumes, bucket and OpenBao. It does **not** use or change the project PostgreSQL/MinIO/OpenBao, their unseal shares or the shared authentication demo.

| Service | Role | Exposure |
| --- | --- | --- |
| `files-ingress` (nginx, TLS) | Serves `index.html`, `app.js`, `style.css`, `crypto/src/` and proxies `/auth`, `/files`, `/uploads` on the **same origin** | `127.0.0.1:18443` |
| `files-backend` | Real backend image behind `container_guard.py`, `FILE_SERVICE_ENABLED=true`, restricted `cloud_app` / `cloud_app_storage` | internal only |
| `files-provisioner`, `files-deleter` | Lifecycle workers ([LIFECYCLE-WORKERS.md](../backend/docs/LIFECYCLE-WORKERS.md)) | internal only |
| `files-db` | PostgreSQL 17 | `127.0.0.1:15432`, for migrations and administration only |
| `files-openbao` | OpenBao 2.7.3, raft storage, TLS | `127.0.0.1:18200`, for init and unseal only |
| `files-minio` | MinIO with TLS | internal only |

Least privilege as configured:

| Identity | PostgreSQL | MinIO | OpenBao |
| --- | --- | --- | --- |
| Web runtime | `cloud_app` (reviewed grants; `SELECT, INSERT` on `file_deletions`) | `cloud_app_storage` | `cloud-kms-runtime` (encrypt/decrypt) |
| Provisioner | `cloud_file_worker` | — | `cloud-kms-provisioner` |
| Deleter | `cloud_file_worker` | `cloud_file_deleter` (Get/Delete only) | `cloud-kms-deleter` (read/delete keys) |

The `cloud_file_worker` role has `SELECT` on `users`, `SELECT/UPDATE` on the operations, files and deletions tables, and `SELECT/INSERT` on `audit_log`.

## Use

Run with a Python that has the backend dependencies:

```
python infra/file-demo.py prepare        # once: protected synthetic secrets + TLS in secrets/file-demo/
python infra/file-demo.py up             # start; initialise/unseal OpenBao; migrate; roles; MinIO users
python infra/file-demo.py status
python infra/file-demo.py session        # development-only session for a synthetic user
python infra/file-demo.py down           # stop, keep data
python infra/file-demo.py destroy --yes  # remove containers, volumes and this demo's secrets
```

The browser must trust `secrets/file-demo/tls/ca.pem` for `localhost`. Use a separate browser profile; do not install the CA system-wide.

Until the frontend calls the API, `session` prints a cookie (`__Host-session`) and a CSRF value. Set them manually in the browser or in an API client. **The OIDC staging client in Authentik is still pending**, because adding it changes the shared Authentik configuration.

## Limits

- This OpenBao has **one** unseal share, stored with the demo's other synthetic secrets. That is acceptable for an isolated local demo, but it is not the project's custody model.
- There is no deletion HTTP route yet (Matilde/Alessandra). Deletion is requested through the repository, as in `infra/e2e-owner-flow.py`.
- The frontend is still a mock. This deployment is the target Chloe integrates against.
