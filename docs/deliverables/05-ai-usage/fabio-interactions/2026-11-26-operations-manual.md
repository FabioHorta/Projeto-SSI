# Fabio: consolidated infrastructure operations manual

Date: 2026-11-26.

## User approval

Fabio replied "sim" to consolidating the operating manual: service start/stop, state/diagnostics, TLS-preserving Compose selection, links to existing maintenance procedures and actions requiring prior confirmation. This scope was documentation only.

## AI contribution

Created infra/OPERATIONS.md and replaced the fragmented infra/README.md command entry point with a concise index. Cross-linked the Authentik/OpenBao guides and corrected the old Authentik administrator-setup status using the already recorded session outcome, without making a new server-state claim.

The manual defines the complete base/storage-TLS/identity/KMS Compose selection and distinguishes routine diagnostics, planned service operations and sensitive maintenance. It explicitly separates TLS success from OpenBao unsealed readiness, and marks administrative recovery verification as temporary-root administration rather than a read-only health command. It preserves warnings that old HTTP persistence/provisioning tools refuse active TLS and historical bootstrap-root commands are no longer routine workflows.

Backend preparation, real OIDC/file integration, certificate activation, actual SecretID rotation and independent share custody remain explicit limitations. Teammate-dependent work remains for the sprint. No new operational automation was added.

## Validation

- Checked helper command names and Compose parameters against current repository source.
- Resolved the combined Compose configuration using .env.example and a temporary synthetic Authentik environment file, filtering relevant inherited environment overrides. Actual .env/.env.auth values were not read by this validation.
- Confirmed the expected seven service definitions, TLS directory argument, internal KMS network, no KMS published port and loopback bindings for published ports.
- Checked local links in the operations manual/index and whitespace with git diff --check.

No new tests were written for this reversible documentation consolidation. No startup/stop/recreation command, real diagnostic network call, credential operation, migration, service change or commit/push was performed. Documented mutating commands are future operator references, not execution evidence.

## Critical analysis and human review

Compose syntax validation cannot prove current service health, network reachability, safe restart/unseal or application integration. No live status is inferred from historical results. A later requested diagnostic review can execute the routine checks; recovery, unseal, credential retirement and certificate activation remain separately explained/confirmed actions.

Fabio approved consolidation. Independent human review of the manual is not claimed.

Artifact: [operations manual](../../../../infra/OPERATIONS.md).
