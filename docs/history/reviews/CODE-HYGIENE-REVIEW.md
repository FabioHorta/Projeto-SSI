# Local code hygiene review

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Date: 2026-11-26. Scope: local Python/backend/operator code and its references, tests and CLI entry points. No remote branch merge, deployment or new feature.

## Changes

- Shortened owned comments/docstrings to at most two source lines. Added concise purpose/mechanism notes to the infrastructure, storage/KMS, controller, recovery, diagnostic and startup helpers.
- Kept detailed security/transaction obligations in backend/UPLOAD-RECOVERY.md and the specialist infrastructure runbooks; short interface docstrings link to these contracts.
- Expanded dense FileService/UploadRepository protocol method declarations with short per-operation documentation. These remain required interfaces, not implementations or default services.
- Removed duplicated TLS outcome definitions by importing the worker's single OUTCOMES set into the Docker driver. Return values and the accepted outcome set are unchanged.
- Normalized excessive blank lines outside string literals. No dependency installation, broad formatter rewrite or module relocation was performed.

## Dead-code assessment

| Finding | Decision |
| --- | --- |
| Duplicated TLS outcome constant | Centralized; one referenced definition remains |
| Protocol ellipses and documented missing adapters | Intentional integration boundaries, not dead executable logic; retained |
| CLI main functions/operator helpers | Referenced by command entry points, documentation or dynamic imports; not removed based on an isolated unused-name search |
| Old bootstrap-dependent KMS harness | Historical/unsupported after root retirement, clearly labelled and referenced by historical evidence; not invoked or silently deleted |
| Synthetic crypto/storage/issuer implementations | Test-only fixtures, not production defaults; retained |
| Unused uuid4 import in Benedita's test_file_policies.py | Identified for its owner's review; her imported contract/policy/test files were preserved |

No additional dead implementation was confirmed by this review. Static references and passing tests are not a mathematical proof that every branch is reachable or all unused code has been found. No real credentials or generated secret directories were scanned.

## Verification

- Compared executable AST fingerprints before/after, excluding docstrings: all reviewed files match except the intended driver change from a duplicate constant to a shared import.
- Scanned owned Python source comments/docstrings: none exceeds two physical lines.
- Backend suite: 103 tests and 20 subtests passed, with the existing Starlette/httpx deprecation warning.
- Infrastructure suite: 66 tests passed.
- All 9 security declaration tests passed; compilation and whitespace checks passed.

Preserved Benedita's schemas.py, permissions.py and test_file_policies.py. No changes to Matilde's shared backend implementation, deployment, public exposure, credentials or Git history.
