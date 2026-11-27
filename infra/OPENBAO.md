# Local OpenBao operator guide

Routine operation: [OPERATIONS.md](OPERATIONS.md). Initial setup/bootstrap-dependent exercises below are historical; bootstrap root has been retired. Preserve the complete TLS Compose selection and use separately reviewed recovery for administrative maintenance.

Owner: Fabio. Configuration: approved [deployment proposal](../docs/history/planning/OPENBAO-DEPLOYMENT-PROPOSAL.md). Initial increment uses synthetic keys only. No backend KMS adapter or real-file workflow is implied.

## Setup

Use the repository's selected Python virtual environment. Install operator-only dependencies:

```powershell
python -m pip install -r infra/requirements-kms.txt
python -m unittest discover -s infra -p test_openbao.py
python infra/openbao.py prepare
docker compose -f compose.yaml -f compose.kms.yaml config --quiet
docker compose -f compose.yaml -f compose.kms.yaml up -d openbao
```

`prepare` exclusively creates secrets/openbao, with a restricted current-user Windows ACL (or mode 0700 on Unix). It refuses any existing directory and never rotates/overwrites secrets implicitly. It generates a 90-day RSA-3072 local CA/server certificate with SANs localhost, openbao and 127.0.0.1. CA private key stays under operator/; only server key/certificate and public CA are mounted read-only at tls/. Never mount or commit the entire operator directory. Local account, Docker administrators, host snapshots and malware remain in the trust model.

The image runs as UID 100/GID 1000. A one-shot root helper with no network and only CHOWN/FOWNER capabilities sets ownership/mode of the dedicated Raft volume root; no recursive data changes or application mounts. The server itself remains non-root. Its explicit bao command avoids duplicate image-entrypoint configuration. No Docker socket, development mode, public UI or auto-unseal.

OpenBao is not healthy until initialized and unsealed. `bao status` exits 2 while sealed; this is intentional, not a reason to delete its volume. The Compose healthcheck retains that distinction. Do not use `--wait` for its first sealed startup.

## Network review

Fabio selected the more isolated option ("faz o mais seguro"): keep internal=true and remove host port publication entirely. The original Docker Desktop host-port discrepancy was not resolved by weakening isolation. There is no localhost:18200 endpoint or ngrok route.

The operator tool launches a digest-pinned temporary curlimages/curl client on the KMS network. It calls https://openbao:8200, verifies the public CA/name, does not follow redirects or use proxies, and has a read-only filesystem, no Linux capabilities and no-new-privileges. Only the public CA is mounted: tokens/shares are sent through binary stdin, not host arguments/environment or secret-directory mounts. The helper is removed after each call. Docker/host administrators can still inspect it. A future containerized backend needs explicitly approved KMS network membership and the public CA; a host-native backend has no direct KMS connection in this layout.

## One-time initialization and local demonstration unseal

```powershell
python infra/openbao.py status
python infra/openbao.py initialize
python infra/openbao.py unseal-local
python infra/openbao.py status
```

Initialization first confirms initialized=false and reserves an exclusive protected output file before submitting the irreversible request. It persists the response, splits three shares and the bootstrap root token into exclusive files, then removes the aggregate response after successful writes. If an error occurs, preserve any reserved/output files and inspect status before proceeding. Never retry init blindly, reset volumes or replace files. No secret value is printed. Network/power failure between server initialization and saving its response cannot be made transactionally atomic by this local tool; stop for recovery review in that case.

`unseal-local` reads share files 1 and 2 exclusively for the approved local demonstration, verifies one share was insufficient and does not install startup auto-unseal. **All shares on one PC are not independent custody.** The team must select custodians, transfer shares securely outside Git, and remove extra local copies only after receipt/recovery is verified. Do not send shares or tokens to chat, AI, issues or logs. Independent custody should use a human-operated unseal procedure, not this two-local-files shortcut.

## Synthetic policy/deletion/persistence checks

```powershell
python infra/openbao.py exercise
docker compose -f compose.yaml -f compose.kms.yaml up -d --force-recreate openbao
python infra/openbao.py status
python infra/openbao.py unseal-local
python infra/openbao.py verify-persistence
python infra/openbao.py cleanup
```

After recreation, wait for the HTTPS listener before querying status; expect initialized=true, sealed=true, HTTP 503. Unseal manually; expect HTTP 200. Never run down -v or remove volumes.

`exercise` creates two synthetic per-file keys; AES-256-GCM Transit encrypts a random 384-byte synthetic RSA-sized blob. That blob is not a real DEK/RSA wrapper or application encryption test. It checks nonexportable/no-plaintext-backup configuration, restricted 1-hour runtime and 15-minute deletion tokens (nonrenewable, no default policy), denied administration and exact-key definitive deletion. It retains test ciphertext/control material in the protected operator directory for restart verification. Neither credential is installed in the backend. The runtime test policy names only the synthetic keys; the deletion token has no wildcard or subpath permissions.

After recreation, verify-persistence must decrypt the control ciphertext and fail to decrypt the ciphertext whose key was deleted. cleanup removes only recorded synthetic keys/policies and revokes their tokens. A partial test failure leaves the progress file for explicit inspection; do not overwrite it or treat an incomplete run as passing. No real-file deletion is performed. These checks cannot prove physical erasure of snapshots, disks, swap or copies of unwrapped material.

## Bootstrap root and recovery review

Update 2026-11-25: authenticated recovery was verified, bootstrap root revoked with Fabio's explicit approval, recovery re-tested without it and the revoked bootstrap file removed. Follow [OPENBAO-RECOVERY.md](OPENBAO-RECOVERY.md). The rationale below describes the recovery requirement that had to be met first.

The bootstrap root token is now revoked and operator/bootstrap-root.token no longer exists. No permanent root is installed in the backend or server. OpenBao 2.7.3 disables the old unauthenticated generate-root endpoints by default; the replacement generate-root-token flow requires authentication in addition to key shares. The dedicated recovery-only AppRole supplies that restricted authentication; temporary root tokens are immediately revoked by the verification procedure. Do not weaken listener settings or put a permanent root back on disk.

Normal application provisioning/renewal and separately approved deletion workflows remain to be integrated. Never put root in FastAPI to bypass this work. Bootstrap-dependent administrative test harnesses now need an explicitly reviewed temporary recovery session; the ordinary backend adapters use restricted runtime credentials.

## Verified local result (2026-11-25)

Seven offline tests and live internal-client checks passed. Service initialized with three shares/threshold two; one share was insufficient. Restricted synthetic runtime/deletion identities passed their allowed and denied operations. Definitive deletion prevented unwrapping retained synthetic ciphertext. After container recreation the service was sealed, required manual threshold unseal, retained its control key and still could not decrypt with the deleted key. Synthetic keys/policies/tokens were removed. The internal HTTPS client rejected a wrong hostname and untrusted CA. Service runs non-root on only the internal KMS network with no host ports; other project services remained healthy.

Unseal shares/recovery login remain in protected local operator files; independent custody is NOT established. Bootstrap root was revoked and its file removed after authorization and verification. No real-file deletion, physical erasure or backend integration is claimed. For Linux reproduction, review UID/GID read access to TLS bind mounts without exposing operator material: the tested deployment is Windows Docker Desktop, not proof of another host's file-permission compatibility.

## Sources

- [OpenBao Raft storage](https://openbao.org/docs/configuration/storage/raft/)
- [Health states](https://openbao.org/docs/api/system/health/)
- [Transit API](https://openbao.org/docs/api/secret/transit/)
- [Root recovery API change](https://openbao.org/docs/api/system/generate-root/)
- [Authenticated replacement](https://openbao.org/docs/api/system/generate-root-token/)
