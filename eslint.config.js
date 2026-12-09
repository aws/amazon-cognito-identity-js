import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: ['dist/**', 'coverage/**', '**/node_modules/**', 'apps/*/dist/**', 'apps/*/.next/**', 'examples/*/dist/**'],
  },
  eslint.configs.recommended,
  ...tseslint.configs.strict,
  ...tseslint.configs.stylistic,
  {
    // Tests exercise untyped boundaries (mocked fetch, cast fixtures, optional
    // response fields), so relax the rules that fight that loose shape.
    files: ['test/**/*.ts', 'integ/**/*.ts', 'e2e/**/*.ts', 'apps/**/*.ts'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
      '@typescript-eslint/no-empty-function': 'off',
    },
  },
  {
    files: ['integ/fixture/**/*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly' } },
  },
  {
    files: ['apps/browser/src/**/*.js'],
    languageOptions: { globals: { document: 'readonly' } },
  },
  {
    files: ['examples/**/*.{js,mjs}'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly', document: 'readonly', FormData: 'readonly' } },
  },
  {
    files: ['apps/server/**/*.{js,jsx,mjs}'],
    languageOptions: {
      parserOptions: { ecmaFeatures: { jsx: true } },
      globals: { process: 'readonly', Response: 'readonly' },
    },
  },
);
