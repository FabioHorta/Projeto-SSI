# Backend completion plan

Authorisation: Fabio asked the assistant to implement the remaining Matilde/backend work on 2026-11-27. Existing FastAPI/SQLAlchemy/Alembic/session source is the foundation. No publish, actual IdP configuration, project database migration, project credential change or destructive data conversion is authorised by this source implementation. Isolated disposable migration/testing is within the validation scope.

Implementation status: source completed; see the [validation evidence](BACKEND-COMPLETION-VALIDATION-2026-11-27.md) and [runtime/integration gates](../../backend/docs/BACKEND-COMPLETION.md). This plan remains a dated record, not a claim of live deployment.

## Design and compatibility

- Preserve legacy models/migrations and add separately named encrypted-file, operation, registered-key and OIDC-state tables. Never migrate plaintext fields into fake encrypted values. The owner-only API serves the new tables only.
- Use Authlib 1.9.10 for OAuth/OIDC and rfc8785 0.1.4 for canonical bytes, with existing cryptography 50.0.2 for registered RSA/ECDSA proofs/verification. Versions were checked against their official package metadata.
- Keep institutional OIDC as the default auth direction, callback `/auth/callback`, 5-minute single-use server-side pre-auth state, PKCE S256, nonce and browser binding. Provider configuration remains operator-supplied; unconfigured OIDC returns safe unavailable responses.
- Bind paired RSA3072/OAEP and ECDSA P-256 public keys through session/CSRF, an expiring single-use challenge and signed canonical association. No private JWK material, submitted key-as-identity or automatic key replacement/revocation.
- Implement owner-scoped durable reservations, unique file/revision, DB-clock leases/fences and atomic shared-audit activation/failure; retain permanent file IDs and unresolved operations. Runtime has no provisioner/root credential fallback. A wrapping adapter may use existing pre-provisioned per-file keys only after live-reservation checks; absent keys remain pending, never recreated.
- Mount the file router with real service dependencies and no fake defaults. Wire read/status and crypto verification against registered key versions. Explicitly disable prototype password routes by default; legacy tests opt in to their isolated mode.
- Settings gain explicit optional OIDC and runtime S3/KMS fields. Enabling file service requires explicit limits/lease configuration and restricted identities; absence fails closed. Do not read real `.env` files while testing.

## Ownership while implementing

1. OIDC: auth/oidc*.py, optional `sessions.create_session(commit=False)` and focused tests. No edits to config/main/migrations.
2. Persistence: files/persistence_models.py, repository.py and focused tests. No edits to legacy models/main/migrations.
3. Keys/verification: auth/key_models.py, key_registry.py, key_router.py, files/crypto.py and tests. No edits to config/main/migrations.
4. Coordinator: shared settings/dependencies/main/migrations, service/wrapping binding, dependency pins, full checks and documentation. Review independent components before integration.

## Gates

Each component adds failing tests first and runs positive/negative cases with synthetic inputs. Final checks include OIDC wrong state/nonce/issuer/audience/expiry/replay, key-proof/binding/encoding negatives, signature/hash/context mismatches, reservation races/fence checks and safe dependency failure. Run actual PostgreSQL tests only in an explicitly isolated test environment; disclose any unexecuted transaction/runtime validation. No commit/push automatically.

## Implementation rulings

- A separate encrypted-file table preserves old data/test compatibility; it costs a later explicit legacy-retirement migration instead of risking destructive conversion now.
- Runtime does not auto-create a missing Transit key: pre-provisioning remains a separate trusted operator/service action. This prevents convenience wiring from silently granting backend provisioning powers.
- Numerical upload quota/lease values are required when enabling file service rather than invented as professor-approved defaults. The operator must review measured timeouts and limits before deployment.
