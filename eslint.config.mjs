import { createPluginEslintConfig } from './shared/lint/eslint.config.mjs';

export default createPluginEslintConfig({
  nodeFiles: ['eslint.config.mjs', 'sidecars/broker/**/*.mjs', 'tests/**/*.mjs'],
  browserFiles: ['sidecars/broker/ui/*.js', 'sidecars/broker/app.js'],
  ignores: ['**/node_modules/**', '**/dist/**', '**/shared/**'],
});
