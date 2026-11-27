# OpenBao local deployment: parameter review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Owner: Fabio. Status: implemented and locally tested, with the network amendment below. Authenticated recovery verified and bootstrap root revoked with explicit approval; independent custody remains pending.

Network amendment approved by Fabio with "faz o mais seguro": retain internal=true, remove host port publishing, operate through an ephemeral restricted HTTPS client on the internal network. The original host-binding rows below are superseded by this amendment; the backend will need explicitly reviewed container network access.

## First increment and selected approach

Run one persistent OpenBao instance on Fabio's PC and reproduce it independently on each developer PC. Use a separate optional compose.kms.yaml. Start with synthetic Transit material; API integration is a subsequent increment. OpenBao protects RSA-wrapped material, never plaintext file DEKs or clear Shamir shares.

Use manual Shamir unsealing rather than an external auto-unseal provider: this avoids a new service/account and makes the restart dependency visible. This is distinct from the application's Shamir file-sharing scheme. Development/in-memory mode contradicts the accepted persistence requirement and is excluded.

## Service and TLS parameters

| Parameter | Proposed value | Purpose/tradeoff |
| --- | --- | --- |
| Image | quay.io/openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 | Official release/image index verified on 2026-11-25; no moving latest tag |
| Mode | bao server with explicit HCL configuration | No dev-mode token or in-memory state |
| Storage | Single-node Raft, path /openbao/data, node_id=local-kms-1 | Named openbao_data volume; persistence, not high availability |
| Host binding | None | No direct access from host/browser/tunnel |
| Network | Separate kms bridge, internal=true | Isolate from storage/identity services and external egress; validate host access under Docker Desktop |
| Cluster address | https://openbao:8201, not published on host | Internal Raft endpoint, no additional node in this prototype |
| API address | https://openbao:8200 on internal KMS network | Ephemeral operator client verifies CA/name; no host API |
| Listener | 0.0.0.0:8200 inside container, TLS enabled, minimum TLS 1.2 | Container interface is not a public host binding |
| Certificate | Local CA-signed server certificate with SAN DNS:openbao, DNS:localhost and IP:127.0.0.1; 90-day validity | Both host and container names are verified; expire/renew explicitly |
| Secret paths | secrets/openbao/tls, outside Git; read-only certificate/key mounts | Protect Windows ACLs; do not mount the CA private key into the service or backend |
| mlock | disable_mlock=true for this Raft/container prototype | Does not guarantee secrets cannot reach host swap/hibernation; document and review host protections |
| UI | Disabled | Initial operation through controlled CLI/API; no extra administration interface |
| Restart | unless-stopped | Process restarts automatically, but manual unsealing is still required |

A local CA is for this development environment, not a public trust authority. Backend clients receive only its public CA certificate and verify TLS; no skip-verification option. No ngrok route, Docker socket or automatic connection to the application container. Host/Docker administrators remain trusted.

## Initialization and unseal custody

Propose 3 unseal shares with threshold 2. After initialization, two different custodians must cooperate to unseal following a restart. Suggested custodians: Fabio, Benedita and a third member chosen by the team. This suggestion does not assign custody without their agreement.

Initialize only once after checking initialized=false. Initialization outputs are highly sensitive: do not print them in tool/chat logs. Prepare protected exclusive files or recipient encryption, and hand shares to custodians outside Git; no automatic messaging. If all shares remain on Fabio's PC, the threshold is only a local demonstration, not independent custody. With fewer than two shares and no recovery path the persistent data becomes unavailable.

Keep the bootstrap root token outside the backend. Use it only for initial policies/Transit setup and restricted token issuance, then revoke it after administration/recovery procedures are verified. Never store unseal shares or a root token in .env.backend or inside the server container. Do not automatically regenerate initialization material or reset volumes on errors.

## Transit and identities

| Item | Proposed value | Meaning |
| --- | --- | --- |
| Mount/key names | transit/, file-<canonical UUID> | One independent KE per file; a shared KE would couple deletion of unrelated files |
| KE type | aes256-gcm96 | Server-side wrapping layer; separate from browser file encryption |
| Export | exportable=false, allow_plaintext_backup=false | Block supported key exports/plaintext backups; snapshots remain a separate risk |
| Provisioning | Separate short-lived administrative context | Create the KE and explicitly set deletion_allowed=true; normal runtime cannot configure/create/delete keys |
| Runtime identity | Token TTL 1h, explicit no-default-policy | Only update on transit/encrypt/file-* and transit/decrypt/file-*; no create capability, so encryption cannot upsert missing keys |
| Deletion identity | Nonrenewable token TTL 15m, no default policy, exact selected key path | Delete only transit/keys/file-<uuid>; never place this credential in the normal backend environment |
| Administration | Operator context outside normal backend | Manage policies/provisioning; it is a trusted authority, not a constrained end user |

For initial tests, issue credentials for synthetic keys only. Token generation/rotation and per-file provisioning for real uploads need a reviewed integration workflow; do not solve that by putting a permanent root/provisioner token in FastAPI. A deleted file's application tombstone must prevent recreation/reactivation under the same logical identity.

Use DELETE transit/keys/<name>, not its soft-delete endpoint. Deletion ACLs must use an exact key path: a trailing glob on keys/file-* could also match subpaths. No export, backup, restore, configuration, rotation or system-admin permissions in runtime/deletion policies. OpenBao does not enforce the application's owner/quorum rules: the separate deletion workflow must validate those approvals before acquiring/using its credential. A compromised deletion identity can exercise whatever key scope it is granted.

## Persistence, backups and acceptance

Do not include OpenBao volumes or KE snapshots in routine application backups. No automatic snapshots/exports in this increment. This does not prove disk blocks, Docker/host snapshots, swap or retained copies are irrecoverable: any cryptographic deletion claim remains conditional on the documented threat model and actual retention controls. Previously unwrapped RSA material copied outside the KE layer is another deletion bypass.

After parameter approval: validate configuration; generate protected TLS material; start sealed/uninitialized; initialize once with controlled custody; unseal; provision only synthetic keys/tokens; test TLS trust/name rejection, allowed wrapping/unwrapping and denied runtime administration/deletion/export; prove separate definitive deletion prevents unwrapping retained ciphertext; recreate the container with its volume and verify it requires unseal and retains state. Never delete real file keys during validation. Record ready, sealed and uninitialized states distinctly.

## Sources

- [Official 2.7.3 release](https://github.com/openbao/openbao/releases/tag/v2.7.3)
- [Raft storage configuration](https://openbao.org/docs/configuration/storage/raft/)
- [TLS listener](https://openbao.org/docs/configuration/listener/tcp/)
- [Transit API, including distinct delete/soft-delete operations](https://openbao.org/docs/api/secret/transit/)
- [Accepted project deployment baseline](../../architecture/DECISIONS.md)

Subsequent implementation generated protected TLS/initialization material and completed synthetic verification. See infra/OPENBAO.md and OPENBAO-IMPLEMENTATION-PLAN.md for actual results. Bootstrap root was revoked and recovery re-tested; independent share custody remains pending. No backend credentials or real-file keys were installed by this increment.
