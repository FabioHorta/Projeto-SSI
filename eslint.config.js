import js from '@eslint/js';
import globals from 'globals';

export default [
  { ignores: ['node_modules/**', '.tools/**', '.venv/**', 'secrets/**', 'dist/**', 'coverage/**'] },
  js.configs.recommended,
  {
    files: ['frontend/**/*.{js,mjs,cjs}'],
    languageOptions: { globals: globals.browser },
  },
  {
    files: ['eslint.config.js', 'security/**/*.{js,mjs,cjs}', '**/*.test.{js,mjs,cjs}'],
    languageOptions: { globals: globals.node },
  },
];
