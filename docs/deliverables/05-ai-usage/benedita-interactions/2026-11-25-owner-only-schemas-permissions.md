# Benedita — owner-only schemas and permissions

Date: 2026-11-25. AI user: Benedita. Tool: OpenAI Codex. Model/version: not exposed in the project record.

Project: **Perdeu-se na Cloud**, Computer Systems Security, UBI, 2026/27.

## Scope and recording method

This record covers the implementation of BEN-N2 after reviewing the owner-only
contract and the accepted sprint decisions. It excludes unrelated conversation
and contains no credentials.

## Implementation context

The owner-only contract existed as a draft on the remote `Contract` branch. The
backend implementation remained on a separate branch, so the new modules were
kept independent of Matilde's pending ORM migration and did not modify
`app/models.py`, authentication, routers or database migrations.

## 01 — Implementation task

**Human prompt — verbatim**

> ok entao podes implementar schemas e permissoes de acordo com o que decidimos?

**AI response — summary**

Codex inspected the accepted owner-only contract, sprint decisions and the real
backend interfaces. It created closed Pydantic schemas for the version 1
multipart envelope, request/response values, upload status and safe error codes.
It also created fail-closed owner-only policy functions for active files and
upload operations. Direct and threshold access deliberately remain unauthorised
because they are phase 2.

**Technical decisions and corrections**

- Unknown fields, versions, sharing modes and noncanonical encodings are rejected.
- UUIDs must use lowercase hyphenated wire form; base64url is unpadded and canonical.
- Part counts and approved size bounds are exposed for the streaming parser.
- Pending, failed, trashed or missing files are not readable, including by their owner.
- Missing and inaccessible resources use the same internal denial so routers can
  produce the shared `404 NOT_FOUND` response without resource enumeration.
- The modules do not duplicate signature verification, JCS, KMS, ORM or authentication.

**Validation and evidence**

Command executed with `backend` on `PYTHONPATH`:

```text
.venv/Scripts/python.exe -m pytest backend/tests/test_file_policies.py -q
.....................                                                    [100%]
21 passed in 0.84s
```

`git diff --check` also completed without whitespace errors.

## Implementation results and limits

Implemented:

- `backend/app/files/schemas.py`
- `backend/app/files/permissions.py`
- `backend/tests/test_file_policies.py`

The router, request streaming, cryptographic verification, ORM model changes and
database migrations remain owned by their designated contributors. Passing unit
tests does not establish an integrated upload/download result.

## Human critical review — pending

| Review topic | Human reviewer | Decision and justification | Evidence/date |
| --- | --- | --- | --- |
| Schema/ORM and authenticated-user compatibility | Matilde | Pending | Pending |
| Cryptographic fields and encodings | Alessandra | Pending | Pending |
| Negative access and unsafe-input cases | Dani | Pending | Pending |
| Router/storage caller integration | Fábio | Pending | Pending |

