# Certificate renewal: candidate preparation only

Owner: Fabio. Date: 2026-11-26. This stage generates and validates separate candidates; it does not activate them, change client trust or restart services.

## What is prepared

Each candidate has a new independent CA and server key/certificate, using the existing approved generators: RSA 3072, SHA-256 signatures, 90-day expiry and SANs for the service name, localhost and 127.0.0.1. CA private keys are separate from server TLS files. This is TLS material, not a change to file encryption keys, OpenBao Transit keys, recovery shares or AppRole credentials.

Candidates are stored under ignored secrets/certificate-candidates/<service>/<random-UUID-hex>:

```text
operator/ca.key       New CA signing key
tls/ca.pem           New public CA
tls/...              New service certificate/private key, using its existing names
PREPARED.json        Validated public fingerprints, expiry and prepared-not-active state
```

Windows directories are restricted to the local operator account using the existing ACL helper. No candidate directory is mounted into any service. Private keys are unencrypted at rest and rely on protected directories, matching the existing demo design. Never send/copy private keys or Git-add the staging folder.

## Commands

```powershell
# Generates one separate candidate for each service.
.venv/Scripts/python.exe infra/prepare-certificate-renewal.py prepare

# Or prepare only one service.
.venv/Scripts/python.exe infra/prepare-certificate-renewal.py prepare --service minio

# Revalidate the selected candidate without changing it.
.venv/Scripts/python.exe infra/prepare-certificate-renewal.py validate --service minio --candidate <candidate-id>
```

Preparation always chooses a fresh random identity; it is not an automatic scheduled renewal. Existing candidate output is never overwritten. A failed/incomplete preparation is preserved for operator review and is not accepted as prepared; there is no automatic deletion or partial cross-service rollback.

Validation checks current validity, issuer/signatures, identities/purposes, RSA-3072/SHA-256, matching staged CA/server private keys and the manifest's fingerprints/identity/state. Only keys inside the selected staged candidate are read. Missing or altered material fails with generic diagnostics, not raw key/certificate output. Stable junctions/symlinks are rejected at candidate/file boundaries. These path checks assume the protected local operator is trusted; they are not a sandbox against concurrent same-user path manipulation or hard links. The unsigned manifest detects accidental changes, not a malicious operator who can rewrite all material.

## Actual preparation evidence

On 2026-11-26 these candidates were generated and independently revalidated by the CLI:

| Service | Candidate identity | State |
| --- | --- | --- |
| MinIO | f3fa2c137e3949359e05ec3200879f3f | prepared-not-active |
| OpenBao | 02f75e6487244a9f81c2fcf98e328740 | prepared-not-active |

All four active public certificate files matched their pre-generation SHA-256 checksums afterwards. No active private keys were read. The preparation tool has no Docker, HTTP or service activation calls. Five focused tests passed, including both generators, overwrite refusal, invalid identities, key mismatch, altered manifest, incomplete candidates and actual Windows junction rejection on directories/key/manifest paths.

Validity begins at generation, not activation. Preparing practice material today does not give it a new 90-day lifetime when activated months later. Revalidate and review freshness at the actual maintenance window; generate a fresh candidate when appropriate.

## Not yet implemented or authorized

Client dual-CA trust rollout, activation, service reload/restart, container key readability checks, restoration of old active configuration and removal of old trust all remain separate reviewed stages. Existing certificate checker CA files expect one CA; any future dual-trust bundle should be designed as a separate client bundle, not blindly concatenated into current active CA files. No transition bundle was installed here.

The present active certificates remain the ones verified by [certificate checks](CERTIFICATE-CHECK.md). Do not copy candidates into active paths manually without an agreed activation/rollback procedure. This stage does not test service acceptance of the new certificate or actual client compatibility.
