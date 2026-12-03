// SAST tool configuration for Assessment Requirement 1

// Plugin for the security rule itself.
const pluginSecurity = require('eslint-plugin-security');

module.exports = [
  // Ignoring these folders so that they are never scanned, we did not write anything in these
  {
    ignores: ['node_modules/**', 'coverage/**'],
  },

  // Using the plugin's own recommended rule set
  pluginSecurity.configs.recommended,

  // Our own settings layered on top so that ESLint doesn't flag ordinary Node.js built-ins as "undefined", & our own measured fail/warn threshold per rule.
  {
    languageOptions: {
      // Using require()/module.exports instead of ES modules.
      sourceType: 'commonjs',
      ecmaVersion: 2021,
      globals: {
        require: 'readonly',
        module: 'writable',
        process: 'readonly',
        __dirname: 'readonly',
        console: 'readonly',
      },
    },
    rules: {
      // Promoted to "error": each maps directly to a real vulnerability
      // Already fixed vulnerabilities within the codebase, a regression here blocks a merge. 
      'security/detect-child-process': 'error',            // /export (CWE-78)
      'security/detect-non-literal-fs-filename': 'error',  // /receipt (CWE-22)
      'security/detect-eval-with-expression': 'error',
      'security/detect-non-literal-regexp': 'error',
      // Left at "warn": this rule flags ordinary obj[key] access as a false positive
      'security/detect-object-injection': 'warn',
    },
  },

  // Using Jest's global functions (describe/test/expect/etc.),only to the tests folder, so production code doesn't rely on them.
  {
    files: ['tests/**/*.js'],
    languageOptions: {
      globals: {
        describe: 'readonly',
        test: 'readonly',
        expect: 'readonly',
        beforeAll: 'readonly',
        afterAll: 'readonly',
      },
    },
  },
];