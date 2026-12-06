# Frontend

Owner: Chloe.

HTML, CSS, and JavaScript interface, without React, and integration with the backend API.

`index.html` loads the API-backed demo in `main.js`: SSO or pseudonymous challenge-response login, an encrypted local key vault, owner-only encrypted files and signed deletion requests. Shared files support direct recipient access or collective Shamir approvals. Plaintext encryption and decryption happen in the browser.

See the [integration history](../docs/history/planning/CURRENT-INTEGRATION-2026-11-27.md) for the original teaching prototype. Automated Node tests cover crypto and selected UI behavior; they do not establish full real-browser or live-backend end-to-end verification.

Run `npm test` here, and `npm run lint` plus `npm run check:crypto` at the repository root.
