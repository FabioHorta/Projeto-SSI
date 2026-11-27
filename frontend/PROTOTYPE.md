# Frontend prototype integration

Source: Chloe's `frontend` branch, commit `993afa5`. UI logic is preserved; cleanup removed only the empty CSS placeholder and its unused HTML link.

This is an in-memory UI prototype. The SSO identifier input and anonymous random ID do not authenticate anyone; upload/list/delete do not access an API or perform encryption or cryptographic deletion. Do not expose this as the secure shared demonstration.

The integration adds `tests/prototype.test.mjs` using Node's test runner and a minimal fake DOM. It checks empty-login handling, literal rendering of an adversarial filename and local logout state. It does not replace real-browser tests or validate institutional login, sessions, keys, persistence or full XSS resistance.

Chloe still integrates the agreed session/CSRF API and specialist browser crypto modules, replaces/disables mock flows, handles pending/retry states and verifies the actual browser behavior. Existing ownership is unchanged.
