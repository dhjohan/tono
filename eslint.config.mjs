import js from '@eslint/js';

export default [
  {
    ignores: [
      '.tmp/**',
      'coverage/**',
      'dist/**',
      'fixtures/**',
      'node_modules/**',
      'reports/bootstrap/raw/**',
    ],
  },
  js.configs.recommended,
  {
    files: ['**/*.mjs'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        clearTimeout: 'readonly',
        process: 'readonly',
        setTimeout: 'readonly',
        URL: 'readonly',
      },
    },
    rules: {
      'no-console': 'error',
    },
  },
];
