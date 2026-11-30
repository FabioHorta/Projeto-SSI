import js from '@eslint/js';
import globals from 'globals';

export default [
  { ignores: ['node_modules/**', '.tools/**', '.venv/**', 'secrets/**', 'dist/**', 'coverage/**'] },
  js.configs.recommended,
  {
    files: ['frontend/**/*.{js,mjs,cjs}', 'infra/shared-demo/public/*.js'],
    languageOptions: { globals: globals.browser },
  },
  {
    files: ['eslint.config.js', 'security/**/*.{js,mjs,cjs}', '**/*.test.{js,mjs,cjs}',
      'infra/shared-demo/browser-smoke.cjs', 'integration/owner-flow/*.cjs'],
    languageOptions: { globals: globals.node },
  },
];
