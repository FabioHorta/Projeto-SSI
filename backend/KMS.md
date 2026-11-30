# Restricted OpenBao Transit adapter

Owner: Fabio. backend/app/kms.py adds only a synchronous wrapping client, not an API, Settings class or administrative workflow. It uses Python's standard library and adds no backend dependency.

## Interface and configuration handover

```python
from pathlib import Path
from app.kms import TransitKms

kms = TransitKms(
    endpoint=settings.kms_endpoint,
    token=settings.kms_token.get_secret_value(),
    ca_file=Path(settings.kms_ca_file),
)
protected_wrapper = kms.wrap(file_id, decoded_rsa_wrapper)
decoded_rsa_wrapper = kms.unwrap(file_id, protected_wrapper)
```

This is a handover target: Matilde's Settings does not contain these fields yet. Do not replace her class/engine. KMS_ENDPOINT, KMS_TOKEN and KMS_CA_FILE are proposed names for that focused integration; no values or root credential were installed in backend settings by this increment. The supplied token must already have only the approved encrypt/decrypt scope. An opaque token cannot be identified as safe merely by its string format.

| Input/setting | Meaning |
| --- | --- |
| endpoint | HTTPS origin, normally https://openbao:8200 inside the internal KMS network; no embedded credentials, path, query or fragment |
| token | Explicit restricted runtime token; no environment/administrator/root fallback; keep out of logs and exception responses |
| ca_file | Public project CA certificate path inside the backend container; never CA private key, server key, root or unseal files |
| timeout | Positive finite value, default 10 seconds per socket operation; not a whole-request deadline |
| file_id | Python UUID from validated state; maps to transit key file-<uuid>, without a caller-controlled path |
| rsa_wrapped_key | Exactly 384 decoded bytes for the initial RSA-3072 owner-only contract; a 32-byte plaintext DEK is rejected |
| Transit envelope | Opaque versioned vault:vN:base64 string, bounded to 4096 characters; preserve it for subsequent unwrapping |
| Service response bound | 16 KiB maximum; deliberately above the small 384-byte wrapper envelope/metadata, not a file-content upload limit |

The API transmits wrapped_key as unpadded base64url. The caller decodes that to bytes before wrap and re-encodes the bytes returned by unwrap for an authorized metadata response. Transit internally expects standard base64. Its API field named plaintext means input relative to the outer KE layer: those bytes are still RSA-encrypted material, not a plaintext file key. The adapter cannot prove arbitrary 384-byte input is valid RSA ciphertext: the shared manifest/signature/key-registration checks remain essential.

## Security boundaries

Only POST transit/encrypt/file-<uuid> and transit/decrypt/file-<uuid> are implemented. Keys must be pre-provisioned. There are no key creation, configuration, deletion, export, backup or root-generation methods. OpenBao policy must also enforce this boundary; do not grant create capability on encrypt, which could permit key upsert.

TLS requires certificate/name verification, minimum TLS 1.2, explicit CA, no proxies and no redirects carrying credentials. There is no automatic retry or unprotected fallback. The adapter runs inside a container explicitly attached to the internal KMS network; the approved OpenBao deployment exposes no host port. Do not reopen a host port to run the backend natively. Its synchronous calls need a sync FastAPI handler or thread offload when used from async code.

Invalid caller input raises ValueError before contacting the service. HTTP/TLS/network failures, missing/destroyed keys, invalid ciphertext and malformed/oversized service responses raise safe KmsUnavailable without upstream details. The adapter intentionally does not infer an HTTP authorization/error status for the router.

On upload, protect the RSA wrapper before durable production-like persistence and activation. On metadata download, authorize the owner and active state before unwrapping; return only the original RSA wrapper. A KMS failure must not activate a file or return an unprotected success. The stored envelope must retain its per-file key association and lifecycle; database/audit/idempotency transactions remain above this layer.

Only the initial owner-only 384-byte RSA wrapper is supported. Do not feed plaintext Shamir shares into this method or silently reuse its length rules for future sharing formats. Collective sharing/deletion need the reviewed schemas/workflows and Alessandra's cryptographic review.

## Verification

From backend/:

```powershell
python -m unittest discover -s tests -p test_kms.py
```

The initial opt-in integration harness was run from the repository root before bootstrap retirement. Bootstrap root is now revoked; do not run this bootstrap-dependent harness unchanged. It needs a reviewed temporary administrative recovery session for synthetic setup/cleanup:

The bootstrap-root synthetic harness (`openbao.py exercise|verify-persistence|cleanup`, `infra/check-kms.py`) was removed on 2026-11-30 after bootstrap-root retirement; see Git history. Current synthetic checks: `python infra/file-demo.py scenario envelopes` (isolated demo OpenBao).

This initial harness uses the currently protected bootstrap root solely for administrative synthetic-key setup/cleanup. It never passes that credential to the adapter. Do not interpret it as a runtime key-provisioning solution. After bootstrap retirement, adapt administrative test execution through an explicitly reviewed temporary recovery session; never put a permanent root back on disk to make this harness work.

The actual kms.py runs in a non-root temporary Python container on only the internal KMS network: read-only, no capabilities, no-new-privileges, bounded process/memory settings. Only the public CA/module/test script are mounted. A synthetic scoped runtime token and random RSA-sized test blob travel via binary stdin, not arguments/environment. Tests check round trip, wrong-file and tamper rejection, then failure after destruction of only the synthetic key. Output is captured; wrapped material is not logged. Synthetic keys/policy/token are removed.

This proves adapter interoperability, not actual RSA/AES browser encryption, API authorization, quorum decisions, cryptographic erasure of snapshots or completed upload integration. Real application token issuance/rotation, per-file provisioning and reviewed deletion workflows remain pending. In a separately authorized follow-up, bootstrap root was revoked and authenticated recovery verified again; that administration change does not add root access to this module.

Recorded final checks on 2026-11-25: 11 KMS unit tests and 14 existing storage unit tests passed; the live internal-network adapter test passed again after the safe-error cleanup correction. Dependency consistency and git diff whitespace checks passed. No commit/push was performed.

Reference: [OpenBao Transit encrypt/decrypt API](https://openbao.org/docs/api/secret/transit/).
