# Anonymous authentication

Anonymous accounts are created from single-use invitations. Invitation secrets are
shown once and only their SHA-256 hashes are stored. The redeemed invitation
retains the user ID of the account it created. Administrators with an
authenticated session can issue one at `POST /auth/anonymous/invitations`; it
expires after 24 hours.

## First use

1. Generate an RSA-OAEP 3072-bit public JWK and an ECDSA P-256 signing public JWK
   in the browser.
2. Send `POST /auth/anonymous/challenge` with `invitation`, `rsa_jwk`, and
   `signing_jwk`. The response contains a base64url canonical JSON challenge.
3. Sign the decoded challenge bytes with the matching ECDSA private key.
4. Send `POST /auth/anonymous/login` with `challenge_id` and the base64url raw
   64-byte ECDSA signature. The backend consumes both challenge and invitation,
   creates a server-generated `anon-…` pseudonym, registers both public keys,
   records the login, and sets the opaque session cookie.

Challenges expire after two minutes. A challenge or invitation can be consumed
only once. The challenge domain is `ssi-anonymous-login-v1`.

## Later logins

Send `POST /auth/anonymous/challenge` with the account `pseudonym`; sign the
returned challenge with the registered ECDSA key and submit it to
`POST /auth/anonymous/login` in the same way. Later challenges use the currently
active signing key registered to that pseudonym.

The login response includes a CSRF token. Send it in `X-CSRF-Token` on
state-changing session and file requests. File and upload routes require an
active RSA-OAEP key and an active ECDSA signing key. Each file route attempt is
written to the audit chain with the authenticated user ID and pseudonym.
