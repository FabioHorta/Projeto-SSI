import js from '@eslint/js';
import globals from 'globals';

export default [
  { ignores: ['node_modules/**', '.tools/**', '.venv/**', 'secrets/**', 'dist/**', 'coverage/**',
    // Third-party code copied byte-for-byte and pinned by hash (see each VENDOR.md); not ours to lint.
    'frontend/crypto/vendor/**'] },
  js.configs.recommended,
  {
    files: ['frontend/**/*.{js,mjs,cjs}', 'infra/shared-demo/public/*.js', 'integration/demo-ui/*.cjs'],
    languageOptions: { globals: globals.browser },
  },
  {
    files: ['eslint.config.js', 'security/**/*.{js,mjs,cjs}', '**/*.test.{js,mjs,cjs}',
      'infra/shared-demo/browser-smoke.cjs', 'integration/demo-ui/*.cjs'],
    languageOptions: { globals: globals.node },
  },
];
