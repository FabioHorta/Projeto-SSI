# DEC-06 external checkpoint storage

The managed project `ssi-audit` is active in Frankfurt (`eu-central-1`), in Daniel's RJ Industries Free organisation. The creation quote was zero per month. Project origin: `https://epzzdohfaggjwdbnvfcd.supabase.co` (it replaced the first project, `giddvbcznhtfvyzazxdp`, whose checkpoints were copied byte for byte from MinIO).

The private `audit-checkpoints` bucket accepts JSON up to 64 KiB. [The applied migration](audit_checkpoints.sql) scopes RLS to a signed Auth session and the administrator-assigned `app_metadata` role and chain. The uploader may insert new objects. The verifier may list and download. Both production roles use `ssi-audit`. Two separate synthetic identities use `permissions-test`. The [live results](../../docs/deliverables/04-validation-plan/evidence/2026-12-01-supabase-checkpoints.md) cover SR-08 and SR-10. Dedicated Auth identities carry no organisation or project management credentials.

## Fábio — uploader configuration

These inputs are for constructing the existing adapter. The application bootstrap does not currently autowire them.

| Input | Value |
| --- | --- |
| `SUPABASE_URL` | `https://epzzdohfaggjwdbnvfcd.supabase.co` |
| `SUPABASE_BUCKET` | `audit-checkpoints` |
| `AUDIT_CHAIN_ID` | `ssi-audit` |
| `SUPABASE_PUBLISHABLE_KEY` | The project publishable key from Daniel |
| `SUPABASE_UPLOADER_TOKEN_FILE` | Protected file outside the repository containing the current uploader access token |
| `AUDIT_SUPABASE_CONFIRM_TOKEN_FILE` | Protected read-only `checkpoint_verifier` token used by the publisher to compare the stored object |

Use the production uploader's dedicated login to obtain a short-lived access token at `POST /auth/v1/token?grant_type=password`. Set the `apikey` header to the publishable key and supply the dedicated login in the JSON body without logging it. Keep the token file readable only by the publisher identity and atomically replace it before expiry. Rotate credentials and revoke sessions if access changes.

```python
import os
from pathlib import Path

from app.audit_checkpoints import SupabaseCheckpointStore

token_file = Path(os.environ["SUPABASE_UPLOADER_TOKEN_FILE"])
store = SupabaseCheckpointStore(
    project_url=os.environ["SUPABASE_URL"],
    bucket=os.environ["SUPABASE_BUCKET"],
    publishable_key=os.environ["SUPABASE_PUBLISHABLE_KEY"],
    key_provider=lambda: token_file.read_text(encoding="utf-8").strip(),
)
# Use the already signed checkpoint bytes from the audit publisher.
store.put(os.environ["AUDIT_CHAIN_ID"], sequence, signed_checkpoint_bytes)
```

The compatible option validated against this project uses the publishable key in `apikey` and the uploader access token in `Authorization`. A failed or unconfirmed write leaves the checkpoint pending. The production publisher and its renewal schedule are deployment tasks.

For dual publication, provision a separate read-only Auth identity for the publisher's confirmation step. It must use the existing `checkpoint_verifier` app-metadata role and the same approved chain scope; it cannot insert, update or delete. The publisher uses this token only to download/list the exact sequence after both writes. Keep Daniel's independent verifier identity and token separate for the monitor process. The worker variables are `AUDIT_SUPABASE_UPLOADER_TOKEN_FILE`, `AUDIT_SUPABASE_CONFIRM_TOKEN_FILE` and `AUDIT_SUPABASE_VERIFIER_TOKEN_FILE`; all paths must be protected and outside the repository.

The live permission harness `security/supabase/verify_permissions.py` now requires three distinct access tokens: `SUPABASE_UPLOADER_ACCESS_TOKEN`, `SUPABASE_CONFIRM_ACCESS_TOKEN` and `SUPABASE_VERIFIER_ACCESS_TOKEN`. Do not run it until the additional confirmation identity is provisioned and the fixture run is approved; it writes a retained synthetic object in the configured chain.

## Daniel — independent verifier and handoff

The existing four dedicated logins were stored locally under `%LOCALAPPDATA%/SSI/ssi-audit-giddvbcznhtfvyzazxdp/` as Windows user-bound DPAPI credentials, with filesystem access restricted to the current Windows user. `uploader.clixml` is the production uploader item. `verifier.clixml` is the independent production reader. The test items have the `test-` prefix. Dual publisher confirmation requires one additional, separately provisioned read-only verifier-role identity; it is not the independent monitor credential.

While signed in as Daniel on that machine, import only the production uploader item locally with `Import-Clixml`. Transfer it to the group's approved password manager and share just that item with Fábio using an item-specific private share. Pass the origin, bucket, chain ID and publishable key as configuration. The DPAPI file depends on Daniel's Windows account and machine. Keep the independent verifier credentials, project administration, and trusted verifier state under Daniel's custody.

The monitor uses the same `SUPABASE_URL`, `SUPABASE_BUCKET` and publishable key and its own `SUPABASE_VERIFIER_ACCESS_TOKEN`. Use the scoped token for authenticated listing or an HTTPS GET at `/storage/v1/object/authenticated/audit-checkpoints/<checkpoint-name>`. Save the exact bytes locally and check the SHA-256 filename digest. The monitor compares bytes and sequence inventories with MinIO Object Lock and retains its own monotonic reference; it does not read the publisher's signing key.

```text
cd backend
python -m scripts.audit_verify verify --checkpoint <downloaded-file> --public-key <trusted-public-key>
```

The CLI verifies a supplied checkpoint. Preserve the latest trusted observation separately for rollback and freshness checks. Automated ingestion, monitoring and outage recovery of the production chain were outside the live Storage run. Organisation-level administrative membership is managed in the Supabase dashboard. The connector used here cannot list those memberships.

## Retention and Free plan

Retain checkpoints through the official assessment date plus 30 calendar days. Project documentation provides the retention interval. The official date was not located, so the calendar end date remains open and no deletion schedule is installed. Retention is an operational rule controlled by Daniel. Administrator access can change policies or delete data. The bucket has no verified WORM/Object Lock protection.

The Free plan currently includes 1 GB of file storage and can pause projects after a week of low activity. Before verification, check project availability and restore a paused project through the dashboard if needed. Keep independently held verification references and monitor quota and pause notices. [Free plan limits](https://supabase.com/pricing) · [Project pausing](https://supabase.com/docs/guides/platform/free-project-pausing).

The security advisor flagged leaked-password screening as disabled. Supabase provides this feature on Pro and above. The dedicated identities use distinct randomly generated passwords. [Password security](https://supabase.com/docs/guides/auth/password-security#password-strength-and-leaked-password-protection).

## Reproduce the permission check

Use only the two `permissions-test` Auth sessions. Supply `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_UPLOADER_ACCESS_TOKEN` and `SUPABASE_VERIFIER_ACCESS_TOKEN` in a private local process. Run `python security/supabase/verify_permissions.py` in the backend dependency environment. The test retains a synthetic signed object and reports statuses and its SHA-256. It does not print passwords, tokens or response bodies.
