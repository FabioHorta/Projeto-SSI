# Authenticated recovery and human share custody

Owner: Fabio. Current result: restricted recovery verified; bootstrap root revoked after Fabio's explicit authorization on 2026-11-25. Recovery was re-tested without it, temporary roots/session tokens revoked, and the revoked bootstrap file removed. The earlier automatic approval rejection was respected until this new authorization. Independent share custody remains pending.

## Recovery identity

The dedicated AppRole mount auth/kms-recovery has role recovery-operator and policy kms-recovery-only. Its protected RoleID/SecretID live only in secrets/openbao/operator/recovery-login.json. SecretID requires manual rotation/revocation: it has no expiry/use exhaustion, avoiding accidental loss of the administrative recovery path. This is a sensitive long-lived entry credential, not a runtime application credential. Keep it separate from distributed shares and from normal backend configuration; each local environment needs its own identity.

Successful login returns only the recovery policy, no default policy, and a hard maximum 600-second token. The policy allows exact authenticated root-generation attempt/update endpoints (including scoped sudo), plus self lookup/revocation. It grants no Transit or policy-administration access, no auth/token/create and no broad wildcard. Recovery additionally requires two distinct shares. Login plus two shares yields full root authority; that is the trusted administrative boundary, not a user authorization mechanism.

The client remains the hardened temporary container on the internal network with trusted TLS; sensitive data crosses stdin, never host command arguments/environment. No root-generation protections were weakened.

## Human-operated recovery

After agreeing on custody, use an interactive terminal:

```powershell
python infra/openbao-recovery.py verify
```

Two custodians enter shares with hidden input. The tool refuses noninteractive input or a getpass echo fallback. It does not read local share files unless --local-demo is explicitly supplied. It does not replace independently operated clients/host trust: the operators must trust the machine/code where they enter shares. A remote independent-custodian workflow needs separate access review; do not grant Docker administration to the whole team as a shortcut.

The command verifies denied direct administration and one-share insufficiency, generates root through the authenticated two-share ceremony, verifies it and immediately revokes it. It verifies the temporary token is invalid, then removes its protected output/journal. Never paste any generated material into logs or chats.

Do not start another ceremony if recovery-ceremony.json/recovered-root.token remain after a failure. Preserve and inspect them. The command refuses to interfere with an existing server-side ceremony and only cancels a failed attempt with its own matching nonce. Network/power loss during issuance cannot be made transactionally atomic by the local tool; review partial outcomes before retrying.

## Retiring bootstrap root (completed locally)

Completed on 2026-11-25 with Fabio's explicit approval. The command below documents the one-time procedure; do not rerun it or recreate a bootstrap root file. It is not required for ordinary startup.

Only after explicit approval, use:

```powershell
python infra/openbao-recovery.py retire-bootstrap --confirm-retire-bootstrap
```

This requires previously verified recovery, rechecks restricted login and the bootstrap fingerprint, revokes the initial root, confirms it is invalid, re-tests recovery without reading bootstrap credentials, revokes the new temporary root, then removes the revoked bootstrap file. --local-demo is solely for the declared local demonstration while shares are still local. This CLI confirmation is an operational guard, not authorization to bypass approval review.

The revocation of that token is irreversible; a new root can be generated only through an available recovery path/quorum. Preserve the recovery login and the agreed two-share availability. Do not revoke/delete the last usable administrative access on an assumption. Once retired, the old bootstrap-dependent exercise/cleanup commands are not a normal operator workflow; future administration must use reviewed bounded recovery sessions rather than placing a permanent root back on disk.

## Share handover: manual responsibilities

1. The team chooses three distinct custodians and records their acceptance; no assignments were made automatically.
2. Associate one numbered unseal share with each holder. Supply it through an agreed protected offline/encrypted channel, with recipient identity verified. The tool does not send anything.
3. Each recipient confirms receipt and recoverable secure storage. Record only the share number, custodian, receipt date and outcome; no share/token values, screenshots or command histories.
4. Demonstrate cooperative unseal in a planned maintenance window before removing staging copies. In an interactive terminal each custodian runs `python infra/openbao.py unseal`, submitting only their own share. Status output contains only public progress/sealed/threshold information.
5. Only after receipt and recovery verification, Fabio removes excess local staging copies by an explicitly agreed procedure. No automatic deletion of share files is implemented. Removing a file does not prove forensic erasure of historical copies/snapshots.

While all three files remain on Fabio's PC, custody is local and host compromise defeats that separation. Do not label this as completed multi-person control. Never auto-unseal using two permanently available local files in the actual team deployment.

Record the non-secret handover in docs/operations/OPENBAO-CUSTODY-RECORD.md. Permanent recovery-credential rotation should create/test a replacement first, invalidate the old SecretID by accessor in a temporary administrative session, then verify the old login fails. That rotation is not performed by this increment.

## Actual results (2026-11-25)

Four recovery tests plus ten OpenBao/operator tests passed. Live login had only the explicit policy and at most 600 seconds TTL. Direct root-token creation, policy changes and Transit access were denied. The first live attempt exposed a data-envelope difference; it was corrected after a failing regression test and the zero-share attempt was canceled. Full two-share ceremonies succeeded before and after bootstrap revocation; their temporary root/session tokens were revoked. Bootstrap root lookup returned 403 after revocation and its revoked file was removed. Independent custody is still pending; these ceremonies used the labelled two-local-share demonstration.

References: [AppRole parameters](https://openbao.org/docs/api/auth/approle/), [authenticated root generation](https://openbao.org/docs/api/system/generate-root-token/).
