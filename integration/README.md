# Integration

Owner: The whole team.

Component contracts, integration instructions, and integration tests. Agree on endpoints, data formats, configuration, and interfaces here before integrating components.

## Contracts

- [Infrastructure integration contract](INFRASTRUCTURE-CONTRACT.md)
- [Frontend crypto and API handoff contract](FRONTEND-HANDOFF-CONTRACT.md)

Status: the frontend handoff version 1 is prepared for Chloe, Alessandra and Matilde to review and sign before dependent coding. Infrastructure review remains pending.

## Demo evidence scripts (`demo-ui/`)

Each script runs against the isolated file demo (`infra/FILE-DEMO.md`) with synthetic accounts and writes the evidence cited in Deliverable 4.

| Script | Checks |
| --- | --- |
| `e2e-complete.cjs` | Full browser run: SSO and pseudonymous login, owner, direct and collective files, deletion, audit (`E2E_ACCOUNT_SUFFIX` selects fresh accounts) |
| `e2e.cjs` | Owner upload/download and crypto-shredding |
| `e2e-anonymous.cjs` | Pseudonymous enrolment with a one-time invitation |
| `e2e-collective.cjs` | Collective k-of-n opening refused below k, accepted at k |
| `e2e-controls.cjs` | Supplementary API/security checks and the auditor view |
| `e2e-security.cjs` | Security-property screenshots |
| `e2e-retained-copy.cjs` | Limit of erasure: a copy downloaded before deletion cannot be revoked |
| `e2e-at20-ephemeral.cjs` | AT-20: approval refused when the backend swaps the open request's ephemeral key |
| `render-evidence.cjs` | Renders captured logs to report images; runs no tests |
| `security_probes.py` | Live probes for T11, T18 and T20 |
| `security_evidence.py` | Security evidence printed as text |
| `shared_deletion_evidence.py` | Read-only proof that deleted files lost their key and object |
| `audit_tamper_demo.py` | Audit tampering detection, on a disposable database only |
| `test_security_evidence.py` | Unit tests for the evidence helpers: `python -m unittest integration/demo-ui/test_security_evidence.py` |
| `browser_helpers.cjs` | Shared login and status helpers |
