# Isolated owner-only file demo

Owner: Fábio. Status, 2026-12-01: complete flows verified in the browser (26/26, `evidence/2026-12-01-final-demo`); first verified 2026-11-27, running locally and verified through `https://localhost:18443` (upload pending → provisioned → active, byte-identical download, deletion to `DELETED` by the worker). Not public.

## What it is

A separate Compose project (`perdeu-se-file-demo`, [deploy/file-demo.yaml](../deploy/file-demo.yaml)) with its own volumes, bucket and OpenBao. It does **not** use or change the project PostgreSQL/MinIO/OpenBao, their unseal shares or the shared authentication demo.

| Service | Role | Exposure |
| --- | --- | --- |
| `files-ingress` (nginx, TLS) | Serves `index.html`, `main.js`, `shared-flow.js`, `style.css`, `crypto/src/` and proxies `/auth`, `/files`, `/uploads` on the **same origin** | `127.0.0.1:18443` |
| `files-backend` | Real backend image behind `container_guard.py`, `FILE_SERVICE_ENABLED=true`, restricted `cloud_app` / `cloud_app_storage` | internal only |
| `files-provisioner`, `files-deleter` | Lifecycle workers ([LIFECYCLE-WORKERS.md](../backend/docs/LIFECYCLE-WORKERS.md)) | internal only |
| `files-db` | PostgreSQL 17 | `127.0.0.1:15432`, for migrations and administration only |
| `files-openbao` | OpenBao 2.7.3, raft storage, TLS | `127.0.0.1:18200`, for init and unseal only |
| `files-minio` | MinIO with TLS; buckets `cloud-ciphertext` and `audit-anchor` (Object Lock) | `127.0.0.1:19090`, for administration and the WORM demo only |

Least privilege as configured:

| Identity | PostgreSQL | MinIO | OpenBao |
| --- | --- | --- | --- |
| Web runtime | `cloud_app` (reviewed grants; `SELECT, INSERT` on `file_deletions`) | `cloud_app_storage` | `cloud-kms-runtime` (encrypt/decrypt) |
| Provisioner | `cloud_file_worker` | — | `cloud-kms-provisioner` |
| Deleter | `cloud_file_worker` | `cloud_file_deleter` (Get/Delete only) | `cloud-kms-deleter` (read/delete keys) |
| Audit publisher | — | `cloud_audit_anchor` (Put/PutRetention only) | — |
| Publisher confirmer | — | `cloud_audit_confirm` (Get/List only, scoped prefixes) | — |
| Independent audit verifier | — | `cloud_audit_verifier` (separate Get/List-only identity) | — |

The `cloud_file_worker` role has `SELECT` on `users`, `SELECT/UPDATE` on the operations, files and deletions tables, and `SELECT/INSERT` on `audit_log`.

The WORM scenario exercises the three checkpoint identities against this isolated
demo: the writer can put but cannot read/list, read-only identities can confirm
the object but cannot write/delete, duplicate writes fail, and Object Lock refuses
administrator deletion or retention shortening. The storage setup detaches the
older `file-demo-anchor` policy from the writer before applying the split
permissions. A passing local scenario does not validate production custody or a
live Supabase+MinIO publication.

## Use

Run with a Python that has the backend dependencies:

```
python infra/file-demo.py prepare        # once: protected synthetic secrets + TLS in secrets/file-demo/
python infra/file-demo.py up             # start; initialise/unseal OpenBao; migrate; roles; MinIO users
python infra/file-demo.py status
python infra/file-demo.py session        # development-only session for a synthetic user
python infra/file-demo.py oidc           # once: separate Authentik client + 2 synthetic users
python infra/file-demo.py login-test     # real OIDC login/logout for both users through the ingress
python infra/file-demo.py oidc-remove    # remove that client and its users from Authentik
python infra/file-demo.py scenario envelopes  # per-participant envelopes + cryptographic deletion
python infra/file-demo.py scenario worm       # writer, separate verifier, inventory and WORM checks
python infra/file-demo.py down           # stop, keep data
python infra/file-demo.py destroy --yes  # remove containers, volumes and this demo's secrets
```

The browser must trust `secrets/file-demo/tls/ca.pem` for `localhost`. Use a separate browser profile; do not install the CA system-wide.

## Login (OIDC)

`oidc` creates **only separately named resources** in the project Authentik: the `ssi-file-demo` provider and application, its own signing key, and users `ssi-file-demo-user` and `ssi-file-demo-user-2` (non-admin, passwords in `secrets/file-demo/oidc.json`). It does not change the brand, its web certificate or the shared authentication demo's client, and `oidc-remove` deletes everything it created.

The callback is `https://localhost:18443/auth/callback` (strict match). `files-ingress` shares the backend's network namespace and proxies only the Authentik routes needed for login, verifying Authentik's certificate. This means the backend reaches the issuer `https://localhost:18443/identity/application/o/ssi-file-demo/` through the same nginx as the browser, trusting the demo CA via `OIDC_CA_FILE`.

Browser login: open `https://localhost:18443/auth/oidc/login`. Requires the project Authentik (`compose.yaml`, profile `auth`) to be running.

**Verified 2026-11-29:** `login-test` passed for both users (identification → password → redirect → session; invalid CSRF denied; logout; revoked cookie replay denied). The project's two Authentik applications coexist, and the brand certificate is unchanged.

`session` remains available as a development-only shortcut.

## Limits

- TLS certificates are valid for 90 days; `up` renews them when fewer than 7 days remain (then re-trust the new CA in the browser profile).
- On this PC, Norton Web Shield intermittently intercepted `localhost` HTTPS and replaced the certificate. If the browser or `up` reports an untrusted "Norton" certificate, add an exclusion for `localhost:18443` and `localhost:18200`.

- This OpenBao has **one** unseal share, stored with the demo's other synthetic secrets. That is acceptable for an isolated local demo, but it is not the project's custody model.
- Deletion has HTTP routes: owner deletion `POST /files/{id}/deletion` and collective deletion requests and approvals under `/shared-files`.
- The demo serves the real frontend (`frontend/`) with browser cryptography. The full browser run is `integration/demo-ui/e2e-complete.cjs`.
