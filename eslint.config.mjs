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
  {
    files: ['src/membrane/**/*.mjs'],
    rules: {
      'no-restricted-syntax': [
        'error',
        {
          selector: "MemberExpression[object.name='JSON'][property.name='parse']",
          message:
            'local/no-raw-json-parse-in-membrane: Membrane schema modules must use strict ingestion, not raw JSON.parse.',
        },
      ],
    },
  },
];
