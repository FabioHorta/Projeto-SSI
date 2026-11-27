# Fabio: SecretID rotation procedure and offline tests

Date: 2026-11-26.

## User approval

Fabio replied "sim" to preparing the procedure and simulated-credential tests without creating/revoking actual SecretIDs. This approves offline preparation, not a live credential switch.

## AI contribution

Added infra/SECRETID-ROTATION.md with role-separated generation, probe validation/cleanup, consumer handover, old credential retirement, separate token handling and rollback/incident boundaries. Reviewed current local source, which configures non-expiring SecretIDs and runtime/provisioner token caps of 3600/900 seconds. No current-server claim is inferred from that source review.

Added backend/tests/test_secretid_rotation.py: the existing AppRoleSession is exercised against a synthetic issuer with all SSL/transport mocked. No production code was changed. This is additional rehearsal/regression coverage of existing behavior; no failing-before-new-production-code TDD claim is made.

## Important findings

AppRoleSession retains the RoleID/SecretID in memory. invalidate() only clears its cached token. Profile-file/dictionary changes do not update an existing instance or a consumer's previously bound get_token callback. A real switch must construct/rebind the components and verify actual file-mount/reload behavior before retiring the old SecretID.

Candidate probe tokens must be separate from the new active token, so test cleanup does not revoke the application's new session. Wrong-policy/TTL responses can already have issued a server token; rejecting them client-side is not token revocation. SecretID and token accessors are distinct. The current session implementation does not provide a token-accessor inventory; a future controlled tool must handle cleanup explicitly.

## Evidence and limits

Six offline tests passed: both-role replacement, separate probe/active tokens, cached old credentials/callbacks, bad candidate response preservation of old access, independent SecretID/token retirement, expiry and accessor-role mismatch. Synthetic server behavior is an explicit modelling assumption, not an actual OpenBao revocation test. No real secrets or CA/profile files were read and no real credentials were generated/replaced/revoked.

Vendor API documentation was consulted to distinguish AppRole SecretID accessor operations from token accessor revocation. Numeric lifetime values come from the local role configuration, not an assertion that the exact values are prescribed by the course.

Independent human review, an executable real rotator, live permission checks, safe profile switching and integration testing remain pending. No Docker/service operation, commit/push, key rotation or recovery identity change occurred.

Runbook: [SecretID rotation](../../../../infra/SECRETID-ROTATION.md). Sources: [OpenBao AppRole API](https://openbao.org/docs/api/auth/approle/), [OpenBao token API](https://openbao.org/docs/api/auth/token/).

Final regression evidence: all 103 backend tests and 20 subtests passed; one existing Starlette/httpx deprecation warning remains. No dependency upgrade was made.
