# OpenBao share-custody handover record

Status: COMPLETED on 2026-12-06 (team meeting, remote session). Threshold 2 of 3, project KMS `perdeu-se-na-cloud-openbao-1`.

| Share label | Custodian | Acceptance | Receipt confirmed | Secure storage | Cooperative unseal evidence | Staging copy on Fábio's PC |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Fábio | Accepted | 2026-12-06 | Personal password manager | Second pair: unsealed together with share 2 | Removed 2026-12-06 |
| 2 | Alessandra | Accepted | 2026-12-06 | Personal password manager | In both pairs: first pair with Benedita, second pair with Fábio | Removed 2026-12-06 |
| 3 | Benedita | Accepted | 2026-12-06 | Personal password manager | First pair, together with Alessandra | Removed 2026-12-06 |

Each custodian entered only their own share through the hidden prompt of `python infra/openbao.py unseal` on Fábio's PC during a remote-control session; no share was spoken, shown on screen or written in the call chat. Non-secret output: [ceremony transcript](../deliverables/04-validation-plan/evidence/2026-12-06-openbao-custody-ceremony.txt).

Results:

1. Sealed start: `{"initialized": true, "sealed": true}`.
2. One custodian alone: `{"sealed": true, "progress": 1, "threshold": 2}`.
3. A second, different custodian: `{"sealed": false}`.
4. After `docker restart`, sealed again; a different pair of custodians unsealed it: `{"http_status": 200, "sealed": false}`.
5. The three local share files were deleted from `secrets/openbao/operator/` and the KMS was stopped.

Limits that remain:

- The recycle bin was emptied after the deletion, and the `secrets` folder is not synchronised to any cloud service (both confirmed by Fábio). Deleting a file still does not prove forensic erasure of the disk.
- Shares were handed over through Signal and Bitwarden, both end-to-end encrypted. Any copy left in either channel after the custodian stored the share should be deleted.
- During the ceremony each share passed through the memory of Fábio's PC, which the operators must trust (see [operator instructions](../../infra/OPENBAO-RECOVERY.md)).
- `secrets/openbao/operator/recovery-login.json` (the recovery identity) still lives on Fábio's PC. It is not enough on its own: root recovery also requires two shares held by different people.

Never record share values, tokens, private keys, credential files or screenshots of sensitive output here.
