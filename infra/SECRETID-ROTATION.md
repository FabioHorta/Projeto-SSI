# OpenBao SecretID rotation: procedure and offline rehearsal

Owner: Fabio. Date: 2026-11-26. Status: preparation only. No real credential was read, generated, replaced or revoked. No executable live rotator is delivered.

## Current project identities

| Role | Auth mount | Token policy | Explicit maximum token lifetime |
| --- | --- | --- | --- |
| runtime | auth/kms-workloads | cloud-kms-runtime | 3600 seconds |
| provisioner | auth/kms-workloads | cloud-kms-provisioner | 900 seconds |

The current local role configuration uses non-expiring/unlimited-use SecretIDs (secret_id_ttl=0 and secret_id_num_uses=0), no default policy and short-lived service tokens. This is observed source configuration, not a fresh server inspection. Rotation does not change these parameters, RoleIDs, ACLs, recovery credentials or cryptographic keys. SecretID expiry/CIDR/one-use constraints require a separate reviewed design.

## Distinct identifiers

RoleID selects the role; SecretID authenticates the client. A SecretID accessor refers to that credential for lookup/destruction. A token accessor refers to an issued token for token-management operations. Never substitute one kind of accessor for the other. OpenBao documents SecretID creation/lookup/destruction in the [AppRole API](https://openbao.org/docs/api/auth/approle/) and token revocation separately in the [token API](https://openbao.org/docs/api/auth/token/).

Destroying a SecretID prevents further logins with it; it must not be treated as revocation of all already-issued tokens. Treat token retirement separately according to the selected normal-maintenance or incident procedure. This distinction is modelled in the tests, not newly verified against the running server.

## Proposed real maintenance sequence — not executed

Rotate one role at a time and preserve runtime/provisioner separation.

1. Obtain separate explicit approval for the real role, generation, switch and eventual irreversible retirement. Confirm inventory of all consumers, their current profile generation and known token accessors. Accessors also require controlled handling; never put secrets/accessors in Git, chats or general logs.
2. Inspect the role/policy configuration through an authorized operator context. Use the existing bounded recovery mechanism if that is the approved maintenance route; revoke its temporary administrative token afterwards. Do not grant credential administration to normal runtime/provisioner roles or recreate permanent root.
3. Generate one replacement SecretID for that same role. Save the response directly to a new exclusive, protected profile and journal its generation/accessor without printing it. Keep the old profile intact. If creation/persistence acknowledgement is unknown, reconcile through the controlled operator context instead of blindly creating untracked credentials.
4. Test a fresh login using the candidate in a separate probe session. Require the exact expected policy, no default/root policy, and lifetime within that role's bound. In a separately approved synthetic fixture, verify intended capabilities and denied operations. Successful login/policy metadata alone does not establish the effective ACL. Record/revoke the probe token and discard its session; a response rejected by the client may still have issued a server token requiring cleanup.
5. Switch all consumers to the candidate profile under a reviewed protected-file update and component-reload procedure. Create a NEW AppRoleSession and rebind/rebuild every consumer using its get_token callback. Obtain and test a fresh active token, separate from the revoked probe token. A file replacement or new variable alone does not update old bound callbacks. The backend's read-only bind mount and reload behavior also need verification before assuming atomic host file replacement is visible inside it.
6. Confirm all consumers use the new generation and required operations succeed; retain the old credential until this confirmation in normal maintenance. Only then destroy the old SecretID through its role-specific SecretID accessor. Verify that a FRESH login using the old credential is rejected and one with the new still succeeds. Cached old tokens are not a valid test of SecretID retirement.
7. Apply the approved token policy: normal maintenance may allow bounded old tokens to expire; suspected compromise needs targeted token/child-token revocation and incident assessment. Invalidate/recreate local consumers as appropriate. No broad mount/token revocation is authorized by this document.
8. Confirm new operation and credential/token cleanup outcomes, remove retired runtime-secret copies under a reviewed local retention procedure and keep only sanitized evidence. Do not claim secure disk erasure of copies/backups. Do not revoke the newly active token when cleaning up probe credentials.

This increment implements none of the real server/file/reload steps above. No uninterrupted application handover can be claimed while the backend and gateway are not integrated.

## Current code constraint: cached credentials

AppRoleSession stores its RoleID/SecretID at construction. invalidate() forgets its cached token only; it does not reload credentials and does not revoke a server token. Existing TransitKms consumers can hold the bound old_session.get_token method. Replacing the profile file, mutating a profile dictionary or assigning a new session variable does not change those existing objects. The next real stage must design and approve the component/file reload, rather than silently patching live private attributes.

The current session class also does not expose/store returned token accessors. A future controlled validation/operator tool must manage probe token cleanup and sanitized incident evidence explicitly, without persisting client tokens. Do not infer a complete incident-token inventory from one known test token.

## Failure decisions

| Situation | Safe decision |
| --- | --- |
| Candidate policy/TTL/login fails | Keep the working old consumer; investigate; clean candidate/test tokens only after identifying them |
| New token was issued but verification response rejected | Treat it as a possible outstanding token, not automatic cleanup |
| Candidate save or creation acknowledgement lost | Reconcile; do not overwrite the live profile or create repeated untracked SecretIDs |
| File changed but process still has old credential | Recreate session and rebind consumers; verify the switch before retirement |
| Reload/operation fails before old retirement | Normal maintenance can return to the still-valid old configuration after review |
| Old SecretID already destroyed | It cannot be restored by copying its old file; repair the new path or issue another explicitly authorized credential |
| Suspected compromise | Normal overlap/rollback assumptions may be unsafe; separately authorize targeted credential/token containment |

## Offline evidence

Run from backend/:

```powershell
python -m unittest discover -s tests -p test_secretid_rotation.py
```

Six tests exercise the existing AppRoleSession against an explicit SyntheticIssuer: two-role replacement, separate probe/active tokens, stale bound callbacks, failed candidate policy/TTL, distinct accessor types, token lifetime and independent token revocation. The SSL context and all transport are mocked, using synthetic strings only; no real CA, profiles, tokens, Docker or OpenBao calls are involved.

The simulated issuer's server behavior is a model assumption informed by vendor documentation. These tests establish client caching/validation behavior and rehearse the procedure; they do not prove current server ACLs, server revocation semantics or application hot reload. Real integration/revocation testing needs separate approval.

Reference operations for a future reviewed tool, not commands to run now: POST auth/kms-workloads/role/<role>/secret-id; POST auth/kms-workloads/role/<role>/secret-id-accessor/lookup; POST auth/kms-workloads/role/<role>/secret-id-accessor/destroy. Token accessor revocation uses POST auth/token/revoke-accessor. API payloads and permissions must be checked against the installed server before implementation. [AppRole API](https://openbao.org/docs/api/auth/approle/), [token API](https://openbao.org/docs/api/auth/token/).
