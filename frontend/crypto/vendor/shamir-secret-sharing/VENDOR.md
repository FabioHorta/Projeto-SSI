# Vendored: shamir-secret-sharing 0.0.4

- Source: npm package `shamir-secret-sharing@0.0.4` (repository: https://github.com/privy-io/shamir-secret-sharing), files `esm/index.js` and `esm/csprng.js`.
- Licence: Apache-2.0 (copy in `LICENSE`).
- Why copied: the frontend is plain JavaScript without a bundler or import map, so a bare `import 'shamir-secret-sharing'` does not resolve in the browser.
- Our only change (Apache-2.0 requires noting it): line 1 of `index.js` was `import { getRandomBytes } from 'shamir-secret-sharing/csprng';` and is now `import { getRandomBytes } from './csprng.js';`.
- Audits (Cure53, Zellic) are claimed by the library's documentation; we did not verify them.

SHA-256 of the files as published in the npm package:

| file | sha256 |
| --- | --- |
| esm/index.js | 9946713e19e736a07d7f5706f15ba665e56f6f629b0264e000aa71170822e102 |
| esm/csprng.js | 72a97c39b95ef7d83c0b17becd0072ba36ae9b02df5a89bfc789c53cde358bd3 |

SHA-256 of the files in this folder (checked by `frontend/tests/shamir-library.test.mjs`):

| file | sha256 |
| --- | --- |
| index.js | 51c74f20834d008364539d4835c0feb43ca553d494bdc216c856dad20c437d50 |
| csprng.js | 72a97c39b95ef7d83c0b17becd0072ba36ae9b02df5a89bfc789c53cde358bd3 |

To update: install the new version in a temporary folder, review the diff, repeat the one-line change, and update this file, the hashes and the test.
