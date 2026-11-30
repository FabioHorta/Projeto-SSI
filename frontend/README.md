# Frontend

Owner: Chloe.

HTML, CSS, and JavaScript interface, without React, and integration with the backend API.

Status: Chloe's in-memory UI prototype is integrated. It is not real authentication, encrypted storage or cryptographic deletion. See [prototype boundaries and tests](PROTOTYPE.md) and [current integration](../docs/sprints/CURRENT-INTEGRATION.md).


## Real owner-only integration

`owner/` contains the real session/API/vault/encrypted file UI. The original index/app remains a reviewed historical in-memory prototype; it does not perform real authentication or storage. Use the isolated test in `integration/owner-flow/README.md` to exercise the owner flow. The public shared profile still serves only authentication until its separate file deployment gates pass.
