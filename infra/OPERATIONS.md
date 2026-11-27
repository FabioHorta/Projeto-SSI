# Infrastructure operations manual

Owner: Fabio. Consolidated on 2026-11-26. Run commands from the repository root in PowerShell with Docker Desktop's Linux engine available. This is a guide, not an automatic startup or maintenance script. This consolidation did not run any service/credential changes.

## Current implementation boundary

| Component | Prepared/deployed capability | Outstanding boundary |
| --- | --- | --- |
| Application PostgreSQL | Existing persistent database, restricted cloud_app role | Reviewed application migrations/integration |
| MinIO | Private ciphertext bucket, restricted identity, active native TLS | Real file-service integration |
| Authentik | Dedicated database/server/worker, loopback administration | Application OIDC/provider integration and reviewed issuer reachability |
| OpenBao | Internal TLS/Raft, manual unseal, runtime/provisioner identities | Independent share custody and reservation-aware application gateway |
| ngrok | Isolated hello-world domain check | Actual app publication not activated |
| Backend container | Dockerfile/Compose/prerequisite guards prepared | Combined source/settings/runtime integration; no image build/start claimed |
| Certificate renewal | Separate validated candidates | Trust transition and activation not performed |
| SecretID rotation | Procedure and simulated tests | Real credential switch/revocation not performed |

These are recorded implementation states, not a claim that every service is running right now. Real application uploads/login remain team integration work for the sprint.

## Compose selection: preserve the TLS profile

Define this argument array in the current PowerShell terminal. It writes no profile or configuration file:

```powershell
$projectComposeArgs = @(
    'compose',
    '--env-file', '.env',
    '--env-file', '.env.auth',
    '-f', 'compose.yaml',
    '-f', 'compose.storage-tls.yaml',
    '-f', 'compose.auth.yaml',
    '-f', 'compose.kms.yaml'
)
```

Use docker @projectComposeArgs for the deployed stack below. The array requires the existing .env and .env.auth; do not regenerate/overwrite them to repair an initialized database. Administrator values are used by Compose only where each service explicitly requires them; they must not become backend runtime credentials. Do not publish resolved configuration or raw environment output.

The TLS override is mandatory whenever recreating MinIO. Base-only docker compose up can replace the current TLS settings with the separate HTTP development profile. The prepared compose.backend.yaml is intentionally excluded from normal operations; do not enable its profile as a shortcut around missing integration inputs. The separate compose.remote.yaml is not the currently used isolated ngrok helper.

## Routine diagnostic sequence

These commands do not start/restart application services or write application test data. The noted TLS helpers create/remove their own temporary diagnostic containers.

```powershell
docker info --format '{{.OSType}}'
docker @projectComposeArgs config --quiet
docker @projectComposeArgs ps --all
.venv/Scripts/python.exe infra/check-environment.py
.venv/Scripts/python.exe infra/check-certificates.py
.venv/Scripts/python.exe infra/check-certificates.py --live
.venv/Scripts/python.exe infra/openbao.py status
.venv/Scripts/python.exe infra/ngrok-demo.py status
```

| Check | Meaning and limit |
| --- | --- |
| Docker Linux engine | Confirms Docker responds; not application readiness |
| Compose config --quiet | Syntax/interpolation validation without printing resolved credentials |
| ps --all | Container state/health; stopped one-shot openbao-volume-init with exit 0 is expected, not a long-running service |
| check-environment.py | Existing storage health/TCP/Git-ignore diagnostics; not the combined Authentik/KMS/backend validator |
| Local certificate check | Public files, validity/names/local CA; no network or private-key reads |
| --live certificate check | TLS handshake, trusted CA/name and expected certificate fingerprint; isolated non-root probes, no HTTP/application request. Cleanup uncertainty is failure |
| openbao.py status | Unauthenticated health read through an internal HTTPS helper; no token/share reads or unseal |
| ngrok status | Contacts the public URL and checks isolated hello-world bytes; not an application login test. If stopped/offline, failure is expected |

Certificate exit codes: 0 PASS, 1 FAIL, 2 optional expiry WARN. No warning threshold is selected by default; --warn-days N enables one for that invocation only. All certificate diagnostics refer to active paths, not the isolated renewal candidates.

OpenBao health: HTTP 200 means initialized/unsealed readiness under this single-node configuration; 503 means sealed; 501 means uninitialized. A sealed service can still pass TLS. Do not treat a successful status command exit as proof that the reported sealed flag is false. An unexpected uninitialized state on this existing deployment requires volume/configuration investigation, not initialize.

## Planned start/stop: service-changing commands

Run only when that operational action has been explicitly approved. Stop ngrok publication first if it is running. Starting existing containers differs from recreating configuration.

### Resume already-created containers

```powershell
docker @projectComposeArgs start postgres minio authentik-db authentik-server authentik-worker
docker @projectComposeArgs start openbao
docker @projectComposeArgs ps --all
.venv/Scripts/python.exe infra/openbao.py status
```

If containers do not exist, start is not an installation procedure. Review the corresponding service runbook and approved provisioning before creating them. Do not blindly run setup/initialize helpers. MinIO must retain its existing TLS command; starting an old HTTP container does not migrate it. OpenBao may require manual unseal after restart. Starting a service does not authorize submitting shares or recovering administrative root.

### Stop existing containers without removing volumes

```powershell
.venv/Scripts/python.exe infra/ngrok-demo.py stop
docker @projectComposeArgs stop authentik-server authentik-worker
docker @projectComposeArgs stop minio openbao
docker @projectComposeArgs stop authentik-db postgres
```

These deliberately interrupt services. They do not delete named volumes. Coordinate with users before a maintenance stop. The ngrok helper stops only its own worker/agent, not every ngrok process on the PC. If it reports that no owned demo is running, do not terminate unrelated tunnels.

### Apply approved configuration changes

Configuration recreation is a separate approved operation, not a routine health command. For a reviewed MinIO configuration change only:

```powershell
docker @projectComposeArgs up -d --no-deps --no-build --pull never --wait minio
```

For a reviewed existing OpenBao service change, --no-deps avoids rerunning its one-shot permissions helper. Do not wait for unsealed readiness before the separately authorized manual-unseal step:

```powershell
docker @projectComposeArgs up -d --no-deps --no-build --pull never openbao
.venv/Scripts/python.exe infra/openbao.py status
```

These are documented commands, not operations executed during consolidation. They can recreate containers; retain the original volumes and complete pre/post evidence as appropriate. Image build/pull/version changes require their own review. No generic recreate-everything command is recommended.

## Administrative recovery and maintenance

| Operation | Required handling |
| --- | --- |
| Manual OpenBao unseal | Coordinate custodians; use the interactive hidden-input procedure in OPENBAO-RECOVERY.md. Independent custody is still pending |
| Local-demo unseal | Explicitly labelled demonstration using local shares; not evidence of two independent people. Do not use automatically |
| openbao-recovery.py verify | Administrative recovery ceremony that obtains then revokes temporary root; not a routine read-only diagnostic |
| Initial root retirement | Already completed; do not run the historical retirement/bootstrap sequence again |
| KMS workload synthetic exercise/cleanup | Changes synthetic keys/tokens and uses temporary administration; requires a planned approved test, not health monitoring |
| Restricted S3 adapter round trip | Creates/deletes its own synthetic object; requires test authorization and the TLS runtime file |
| TLS candidate prepare/validate | Preparation approved separately; writes new candidates/reads staged keys, never activates by itself |
| Active certificate/CA replacement | Not implemented here; requires reviewed trust rollout, activation/rollback and explicit confirmation |
| SecretID switch/destruction | Only procedure/tests exist; no live rotator. Approval and verified consumer handover precede retirement |

Never use down -v, volume pruning or --remove-orphans to repair this stack. Authentik/OpenBao are part of the same Compose project and can be reported as orphans when someone selects only a subset of its files. Do not delete application data, reinitialize OpenBao, recreate bootstrap root or reset database passwords as a diagnostic action.

## Troubleshooting decisions

| Symptom | Next check/action |
| --- | --- |
| Docker unavailable | Start/check Docker Desktop with the user; do not rewrite service configuration |
| Compose reports missing .env.auth | Verify the existing file and intended stack; do not generate a replacement secret key/password for the existing Authentik database |
| MinIO client rejects HTTP or HTTPS fails | Confirm the active TLS override, endpoint and CA path; never disable verification to make the check pass |
| Local cert PASS but live mismatch | Service may present a different certificate; investigate its mounts/configuration. Do not overwrite active files blindly |
| TLS probe reports CLEANUP_UNCONFIRMED | Inspect the exact labelled probe ownership/state using CERTIFICATE-CHECK.md; no broad Docker cleanup |
| OpenBao sealed | Follow the separately approved custodian unseal workflow, not initialize or root recovery by default |
| OpenBao uninitialized unexpectedly | Investigate the expected existing Raft volume/configuration before any mutation |
| Old persistence/provisioning tool refuses TLS | Expected safeguard: check-persistence.py/restricted-access.py are HTTP-only; do not downgrade MinIO to run them |
| Backend source/Settings guard blocks | Expected until Matilde's shared implementation and runtime wiring are integrated; no fake service bypass |
| ngrok unavailable | Check its owned worker and local setup privately; infrastructure health is independent of that public page |
| Diagnostic is inconclusive | Preserve safe evidence and investigate; do not label an unexecuted check as passed |

Inspect logs locally when necessary; redact credentials, session values, shares and submitted data before sharing excerpts. No blanket log dump is part of this manual. Host/Docker administrators remain trusted; local ACLs do not remove their authority.

## Specialist procedures and ownership

| Topic | Authoritative detail |
| --- | --- |
| MinIO TLS and host/container endpoints | [MINIO-TLS.md](MINIO-TLS.md) |
| Local and live TLS diagnostics | [CERTIFICATE-CHECK.md](CERTIFICATE-CHECK.md) |
| Isolated renewal candidates | [CERTIFICATE-RENEWAL.md](CERTIFICATE-RENEWAL.md) |
| SecretID rotation preparation | [SECRETID-ROTATION.md](SECRETID-ROTATION.md) |
| OpenBao deployment/history | [OPENBAO.md](OPENBAO.md) |
| Administrative recovery and custody | [OPENBAO-RECOVERY.md](OPENBAO-RECOVERY.md), [custody record](../docs/operations/OPENBAO-CUSTODY-RECORD.md) |
| Authentik deployment/OIDC handover | [AUTHENTIK.md](AUTHENTIK.md) |
| Isolated ngrok helper | [NGROK-DEMO.md](NGROK-DEMO.md) |
| Restricted identities/history | [RESTRICTED-ACCESS.md](RESTRICTED-ACCESS.md); HTTP-only live CLI currently refuses TLS |
| Backend container prerequisites | [backend/CONTAINER.md](../backend/CONTAINER.md) |
| Upload recovery interfaces | [backend/UPLOAD-RECOVERY.md](../backend/UPLOAD-RECOVERY.md) |
| Team-dependent integration work | [Fabio integration plan](../docs/history/planning/FABIO-INTEGRATION-PLAN.md), [team objectives](../docs/history/planning/OBJECTIVES-BY-NEXT-SPRINT.md) |

Fabio owns infrastructure operation and its handover. Matilde's auth/models/migrations/config integration, Alessandra's crypto, Dani's audit, Chloe's UI/API and Benedita's contract reviews remain sprint work; this manual does not implement or authorize their changes.

## Validation of this consolidation

Commands/flags were checked against the existing Compose files and helper source. Combined Compose syntax/TLS selection was checked with placeholder environment values only. Mutating commands were not executed, credentials were not read and no live status was inferred from historical evidence. Routine diagnostics may be executed in a separate requested review.


## Current shared authentication demo ? 2026-11-27

The separate shared HTTPS profile is now configured and running. Earlier hello-world/unconfigured descriptions above concern the earlier setup. Use [SHARED-HTTPS-DEMO.md](SHARED-HTTPS-DEMO.md) for current lifecycle, identity prefix, restrictions and validation scope.
