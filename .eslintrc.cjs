module.exports = {
  root: true,
  parser: '@typescript-eslint/parser',
  parserOptions: { ecmaVersion: 2021, sourceType: 'module' },
  plugins: ['@typescript-eslint'],
  extends: ['eslint:recommended', 'plugin:@typescript-eslint/recommended'],
  env: { node: true, es2021: true },
  rules: {
    '@typescript-eslint/no-explicit-any': 'off',
    'no-control-regex': 'off',
  },
  ignorePatterns: ['dist', 'node_modules'],
};
