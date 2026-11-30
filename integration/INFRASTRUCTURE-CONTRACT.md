# Infrastructure integration contract

Status: proposed by Fábio; review with Matilde, Alessandra, and Daniel before application integration.

## Hosting model

Fábio's PC hosts the shared demo. Other members deliver component code for integration; running their own database or object store is optional. Browser users will access the integrated application through one HTTPS ngrok endpoint when ready. The server PC must remain powered on with Docker running during demonstrations.

## Connection settings

| Setting | Backend running on the host | Backend in the `storage` Compose network |
| --- | --- | --- |
| PostgreSQL host | `127.0.0.1` | `postgres` |
| PostgreSQL port | `55432` (or configured `POSTGRES_PORT`) | `5432` |
| Database | `cloud_files` (or configured `POSTGRES_DB`) | Same |
| S3 endpoint | `http://127.0.0.1:9000` | `http://minio:9000` |
| S3 region | Propose `us-east-1` | Same |
| S3 addressing | Propose path-style addressing | Same |

Hostnames such as `postgres` and `minio` are for containers, not for the frontend browser. Host port overrides do not change container ports.

## Ownership and boundaries

- Fábio: services, volumes, service connectivity, local configuration, and deployment documentation.
- Matilde: database schema/migrations, application authentication and authorisation, API, and database transactions.
- Alessandra: encryption, decryption, keys, secret shares, and the conditions for cryptographic deletion.
- Daniel: audit event format, integrity verification, and security validation.
- Chloe: browser interface and API integration. Browser code must never contain PostgreSQL or MinIO administrator credentials.

The backend must use a dedicated restricted database role and restricted storage identity before integration. The existing `.env` identities are local infrastructure administrators and must not be copied into frontend configuration. Names and privileges of application identities are pending agreement; they have not been provisioned.

## Proposed data flow

The browser talks to the application API. The backend authorises the operation and coordinates storage of ciphertext in MinIO and metadata in PostgreSQL. Encryption location and key custody remain subject to Alessandra's design; this contract does not assume server-side access to plaintext keys. No public buckets or direct public storage links are configured.

## Decisions to agree

1. Application database role, migration role, schema, and credentials delivery.
2. Bucket names, object identifiers, restricted S3 operations, upload limits, and error behaviour.
3. Which component encrypts files and how keys/shares are kept separate from ciphertext and backups.
4. Upload failure recovery when a database operation succeeds but an object operation fails, or vice versa.
5. Audit events and identifiers for both identified and pseudonymous users.
6. One local application entry point, proposed port 8080, to serve the UI and route API calls before enabling ngrok.

This document is a proposal, not a record of team approval.
