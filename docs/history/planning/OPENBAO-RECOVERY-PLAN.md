# Authenticated recovery and share-custody increment

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-25. Owner: Fabio. Fabio asked to implement the remaining infrastructure work. Parameters explained before activation; no public port, weaker listener setting or application-side root token.

## Design

Use a dedicated AppRole mount auth/kms-recovery and role recovery-operator. Compared with keeping a permanent root token, the login can only access exact root-generation endpoints, inspect/revoke its own token and must still provide the existing two-of-three shares. Certificate login would introduce certificate renewal/expiry as a recovery dependency; this increment uses a protected operator SecretID instead. It is not a replacement for independent custody.

| Parameter | Value and reason |
| --- | --- |
| bind_secret_id | true; login requires RoleID and SecretID |
| secret_id_ttl / secret_id_num_uses | 0 / 0; credential does not expire or exhaust silently and lock out administration; rotate/revoke manually after testing a replacement |
| token_ttl / token_max_ttl / token_explicit_max_ttl | 600 seconds; hard 10-minute session cap |
| token_no_default_policy | true; only the explicit recovery policy |
| Permissions | Exact sys/generate-root-token/attempt and /update paths, plus lookup-self/revoke-self; no Transit, policy administration or root-token creation through auth/token/create |
| sudo | Only on exact root-generation paths if required by OpenBao; no broad sys/* grant |
| Secret location | Protected secrets/openbao/operator/recovery-login.json; never backend env, service mounts, command arguments or logs |

The entry credential alone cannot decrypt/delete file keys or complete root generation. A party with the login plus two shares can obtain root and administer everything: that is the intended trusted recovery boundary. Since all shares are initially local, host compromise remains sufficient until independent custody is established.

## Implementation/validation

- [x] Add offline tests for narrow policy, token limits, OTP decoding and live recovery without reading bootstrap credentials.
- [x] Add operator recovery module with exclusive credential reservation and safe outputs; do not overwrite existing auth mounts/roles/policies.
- [x] Provision AppRole with bootstrap root and verify restricted login/denied operations.
- [x] Run the authenticated quorum ceremony, verify a single share is insufficient and the recovered token is root; immediately revoke the temporary root and session tokens.
- [x] Only after verified recovery, revoke the initial root; repeat recovery without reading bootstrap material, revoke the temporary root, then remove the revoked bootstrap file.
- [x] Add human-operated unseal/share submission and custody handover instructions. Do not assign custodians, send secrets or delete remaining share copies on the user's behalf.

Actual result: 14 combined operator/recovery tests passed and a live two-share ceremony succeeded; its temporary root/session tokens were revoked. Attempted execution of bootstrap-root revocation was rejected by automatic approval review as an irreversible administrative action requiring explicit approval now. It was NOT executed and was not bypassed. The bootstrap file/token remain protected and active. Independent custody is pending the team's real handover.

Subsequent authorized result, superseding the previous blocked state: Fabio explicitly approved revocation with "podes e manda me a msg para mandar para a matilde e para a beni". Recovery was re-verified before retirement, bootstrap revocation was confirmed by HTTP 403, recovery succeeded again without reading bootstrap material, its temporary root/session tokens were revoked, and the revoked bootstrap file was removed. Independent custody is still pending.

Failure handling: retain protected progress files on partial failure, never silently recreate credentials/reset Raft data, do not auto-retry irreversible token issuance, and do not interfere with someone else's in-progress recovery ceremony. No snapshots are created.

Sources: [AppRole API](https://openbao.org/docs/api/auth/approle/), [authenticated root generation](https://openbao.org/docs/api/system/generate-root-token/).
