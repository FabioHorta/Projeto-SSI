# Browser demonstration walkthrough

Owner: Benedita. Driver: Chloe. Technical handoffs: Matilde for authentication and authorisation, Alessandra for browser cryptography, Fábio for infrastructure and storage, Daniel for audit and negative evidence.

Status: rehearsal script. Mark each result with actual evidence before using it in the final presentation. A planned or partially implemented step must not be presented as completed.

## Demonstration objective

In one short browser session, demonstrate that:

1. A real Authentik/OIDC application session is established.
2. A synthetic file is encrypted in the browser before upload.
3. The owner can download and restore the same bytes locally.
4. Another authenticated user cannot access the owner's file.
5. Altered ciphertext is rejected and never offered as a usable download.
6. A repeated upload request does not create a duplicate resource.

The core path is owner-only. Direct sharing, threshold sharing, pseudonymous authentication, crypto-shredding and external audit checkpoints are explained as later or incomplete work unless actual integrated evidence exists before the presentation.

## Roles during the demonstration

| Person | Responsibility during the walkthrough |
| --- | --- |
| Benedita | Introduces the objective, names trust boundaries, controls timing and states limitations honestly |
| Chloe | Drives the browser and explains visible loading, pending, success and error states |
| Matilde | Explains Authentik/OIDC, the application session and the second-user denial |
| Alessandra | Explains AES-GCM, RSA-OAEP, the signed manifest and why tampering fails |
| Fábio | Confirms the entry path, private storage and service health without exposing credentials |
| Daniel | Confirms the expected audit/negative evidence and records actual results |

Only one person drives the browser. Other speakers do not take control mid-step unless the rehearsal explicitly assigns a handover.

## Required test data

- One small synthetic file below 1 MiB, for example `demo-evidence.txt` or a non-sensitive generated image.
- Record its SHA-256 digest before the demonstration.
- Two non-admin Authentik demonstration accounts: `ssi-file-demo-user` (`Owner`) and `ssi-file-demo-user-2` (`Other user`). Store their passwords only in the protected local demo secrets, never in Git or these notes.
- A clean application state or a known unique synthetic filename for the rehearsal.
- One reviewed tampering method that changes a copy of ciphertext, never a real user's stored object.

Never use personal documents, real credentials, private keys, access tokens or production data.

## Preflight one day before

| Check | Expected evidence | Result |
| --- | --- | --- |
| Freeze the demonstrated commit | Commit hash recorded in speaker notes | Pending |
| Run backend contract tests | Passing output recorded | Pending |
| Run browser crypto tests | Round trip and invalid-tag tests pass | Pending |
| Verify Authentik login | Owner and other-user sessions work independently | Pending |
| Verify first-use key setup | Challenge/proof registers both public keys and sends no private key | Pending |
| Verify upload and download | Restored SHA-256 equals source SHA-256 | Pending |
| Verify pagination | Bounded page and opaque `next_cursor` behavior match the contract | Pending |
| Verify denial | Other user receives generic `404 NOT_FOUND` | Pending |
| Verify retry | Same operation ID and bytes create one resource | Pending |
| Verify tampering | Modified ciphertext is rejected | Pending |
| Verify audit evidence | Success and denial events exist without secrets | Pending |
| Verify file-demo URL | `https://localhost:18443` serves the application, OIDC and file routes in the trusted demo browser profile | Pending |
| Verify ngrok use | The file demo stays on loopback by default. When it is switched to the reserved ngrok origin (`file-demo.py public`), the whole app (login and file routes) is reachable there only while the tunnel runs. The final browser evidence (2026-12-01) was recorded this way and the tunnel was closed afterwards | Pending |

If a row remains pending, either finish and record it or remove the corresponding claim from the live demonstration.

## Preflight thirty minutes before

1. Start the isolated file-demo services and the project Authentik required by the reviewed local deployment.
2. Confirm PostgreSQL, object storage, FastAPI, Nginx and Authentik health without showing secret values.
3. Confirm that `https://localhost:18443` serves the local application and routes `/auth`, `/files` and `/uploads` through the file-demo ingress.
4. Decide the origin: loopback (`file-demo.py local`) or the reserved ngrok origin (`file-demo.py public <url>` plus a running tunnel). With ngrok the whole app, including file routes, is publicly reachable while the tunnel runs. Close the tunnel afterwards.
5. Keep PostgreSQL, object-storage administration, KMS administration and service consoles private or loopback-only.
6. Open a clean browser profile for `ssi-file-demo-user` and a separate private window or profile for `ssi-file-demo-user-2`.
7. Clear stale application sessions and UI state. Do not delete material evidence needed by the test plan.
8. Close password managers, notifications, personal tabs and terminals containing secrets.
9. Set browser zoom and window size, then rehearse without changing them.
10. Confirm that the dedicated browser profile trusts the file-demo CA for `localhost`; never bypass a certificate warning during the presentation.

## Live walkthrough

Target duration: 8 to 10 minutes.

### Step 1 Open the application

Time: 30 seconds.

Action:

- Chloe opens `https://localhost:18443` in the dedicated demo browser profile.
- Benedita states that the file path is `browser -> local file-demo Nginx -> FastAPI`, while the same local origin proxies the required Authentik login path. PostgreSQL, MinIO and OpenBao are not browser targets.

Expected result:

- The unauthenticated screen offers the real Authentik login.
- No file list or previous user's data is visible.

Do not claim:

- That the app is only local when the ngrok origin is active. In that mode the whole app is publicly reachable while the tunnel runs. By default the demo runs on `https://localhost:18443`.
- That local browser TLS continues unchanged to every internal service. TLS for the browser connection terminates at the local file-demo Nginx ingress.
- That HTTPS by itself provides application authorisation.

### Step 2 Authenticate the owner

Time: 60 seconds.

Action:

- Chloe navigates through `GET /auth/oidc/login` and authenticates as `ssi-file-demo-user` (`Owner`).
- The browser returns to the application and calls `GET /auth/session`.

Expected result:

- `/auth/session` returns the authenticated `id`, nullable `pseudonym`, `role` and session-bound `csrf_token` fields.
- The UI treats `id` as the account/owner identifier and does not infer file permission from `role`.
- The application uses its server-managed session cookie; no bearer token is shown or stored in localStorage.
- The initial owner file list loads with `GET /files?limit=50`; a non-null opaque `next_cursor` is passed unchanged for the next page.

Speaker cue for Matilde:

- Authentik currently provides the OIDC demonstration account. Connection to an external institutional provider is a separate integration step unless completed and tested before the presentation.

### Step 2A Complete first-use key setup when required

Time: 45 to 60 seconds. Skip only when the rehearsed owner already has the correct local vault and registered key versions.

Action:

- If no local bundle exists for the authenticated `id`, the browser generates RSA-OAEP-3072 and ECDSA P-256 key pairs.
- Chloe calls `POST /auth/keys/challenge`, signs the returned canonical association locally and completes `POST /auth/keys`.

Expected result:

- The backend returns the registered `rsa_key_id` and `signing_key_id`.
- Only public JWKs and the proof signature cross the network; passwords and private keys remain in the encrypted local vault.
- File actions remain unavailable until registration succeeds.
- A missing local bundle for previously registered keys is reported as a key-recovery problem, not silently treated as first use.

### Step 3 Select and prepare the file

Time: 60 seconds.

Action:

- Chloe selects the synthetic file.
- The UI moves through a visible preparing/encrypting state.

Expected result:

- The browser generates the file ID, AES DEK and nonces.
- Content and filename/MIME metadata are encrypted locally with AES-256-GCM.
- The DEK is wrapped with RSA-OAEP.
- The JCS manifest is signed using ECDSA P-256 with SHA-256.
- No success message appears before the API confirms completion.

Speaker cue for Alessandra:

- The manifest is signed, not AES-encrypted. The private filename and MIME are inside the encrypted metadata envelope.
- The server receives ciphertext and encapsulated key material, not the plaintext file DEK or private keys.

### Step 4 Upload and observe truthful status

Time: 60 to 90 seconds.

Action:

- Chloe starts the upload.
- If the API returns `202`, she shows `Pending` while the client polls the operation status.

Expected result:

- The request uses one `Idempotency-Key` and the five agreed multipart parts.
- Pending is not displayed as success.
- Completion adds one file reference to the owner's list.
- A terminal safe error includes a request ID and no infrastructure details.

Optional evidence:

- Open the Network panel only if rehearsed. Do not expose cookies, CSRF tokens or credentials on the projector.
- It is sufficient to explain the part names; do not dump ciphertext or signatures into the console.

### Step 5 Download and restore locally

Time: 60 to 90 seconds.

Action:

- Chloe chooses the uploaded file.
- The browser retrieves encrypted metadata, manifest, signature, wrapped key and ciphertext.

Expected result:

- The browser verifies the signed manifest and all digests.
- It unwraps the DEK and performs authenticated AES-GCM decryption locally.
- Only after a valid tag does the UI create the usable download.
- The restored file's SHA-256 equals the recorded source digest.

If the UI does not display digests, record the equality immediately after the browser step using the agreed validation method. Do not rely only on the filename or visual similarity.

### Step 6 Prove second-user denial

Time: 60 seconds.

Action:

- Chloe logs out. The UI clears the owner list, decrypted names, object URLs and unlocked-key references.
- In the separate browser profile, she logs in as `ssi-file-demo-user-2` (`Other user`).
- The other user attempts to access the recorded owner file ID through the normal UI or the rehearsed request path.

Expected result:

- The owner's file does not appear in the other user's list.
- Direct access returns the same generic `404 NOT_FOUND` response as a missing resource.
- No encrypted metadata, filename, ciphertext or wrapper is released to the other user.

Speaker cue for Matilde and Daniel:

- The generic response prevents file-ID enumeration and the denied attempt is audited without logging secrets.

### Step 7 Prove tampering rejection

Time: 60 seconds.

Action:

- Return to the owner session if required by the reviewed harness.
- Use a copy of the synthetic ciphertext and flip one byte with the agreed test harness.
- Attempt local restoration through the same public crypto helper used by the UI.

Expected result:

- Digest verification or AES-GCM authentication fails.
- The UI presents a safe integrity error.
- No partial plaintext, preview, object URL or download is produced.

Do not alter the live MinIO object manually during the presentation. If no reviewed browser harness exists, show the recorded automated negative test instead and state that it is test evidence rather than a live browser action.

### Step 8 Prove idempotent retry

Time: 45 seconds. This step may be pre-recorded if deliberately losing a response is too risky for the live demo.

Action:

- Repeat the prepared upload using the same operation ID and exactly the same encrypted bytes.

Expected result:

- The API returns the existing pending or completed result.
- The list contains one resource, not two.
- Reusing the same operation ID with changed bytes is rejected with `409 UPLOAD_CONFLICT` in the recorded negative test.

### Step 9 Close with scope and limitations

Time: 30 seconds.

Benedita states:

- Demonstrated: Authentik application login, owner-only encrypted round trip, second-user denial, tampering rejection and idempotent retry, but only if all were actually observed.
- Not demonstrated unless separately completed: institutional-provider federation, pseudonymous authentication, Shamir threshold opening, crypto-shredding, recoverability guarantees and externally anchored immutable audit.
- Browser encryption protects against storage that sees ciphertext, but not against malicious JavaScript delivered by a compromised application origin.

## Failure handling during the presentation

| Failure | Response |
| --- | --- |
| Local file-demo unavailable | Stop the live file walkthrough and use only previously recorded evidence; do not switch the file steps to ngrok |
| ngrok login demo unavailable | Continue only with the independent local file demo if its Authentik flow is healthy; state that the remote (ngrok) demonstration is unavailable |
| Authentik unavailable | Stop; do not bypass authentication with a fake user ID or old password route |
| Upload remains pending | Show pending/manual status and continue only with a previously completed synthetic file |
| Storage or KMS unavailable | Show the safe service error; do not claim the upload succeeded |
| Download verification fails unexpectedly | Preserve the request ID, do not offer the file and move to recorded test evidence |
| Other user receives data | Stop the demonstration and treat it as a security defect |
| DevTools exposes a secret | Close it immediately and rotate/revoke the affected value after the session |

## Final rehearsal record

Complete this table during the final full rehearsal.

| Step | Actual result | Evidence | Speaker | Duration | Ready |
| --- | --- | --- | --- | --- | --- |
| Application entry |  |  | Benedita and Chloe |  | No |
| Owner login |  |  | Chloe and Matilde |  | No |
| First-use key setup |  |  | Chloe and Alessandra |  | No |
| Browser encryption |  |  | Chloe and Alessandra |  | No |
| Paginated owner list |  |  | Chloe and Matilde |  | No |
| Upload and status |  |  | Chloe and Fábio |  | No |
| Download and byte equality |  |  | Chloe and Alessandra |  | No |
| Second-user denial |  |  | Matilde and Daniel |  | No |
| Tampering rejection |  |  | Alessandra and Daniel |  | No |
| Idempotent retry |  |  | Chloe and Fábio |  | No |
| Scope statement |  |  | Benedita |  | No |

The walkthrough is presentation-ready only when every claimed live step is marked `Yes`, the evidence location is recorded and the total rehearsed duration fits the allotted slot.
