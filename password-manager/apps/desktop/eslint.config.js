import js from '@eslint/js';
import globals from 'globals';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist', 'node_modules', 'src-tauri'] },
  {
    files: ['**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.strict],
    languageOptions: { ecmaVersion: 2022, globals: globals.browser },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Security: forbid dynamic code execution and raw HTML injection.
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-properties': [
        'error',
        { object: 'navigator', property: 'clipboard', message: 'Copy secrets through the Rust core (history-excluded, auto-cleared).' },
        { object: 'window', property: 'localStorage', message: 'Never persist vault data in the webview.' },
        { object: 'window', property: 'sessionStorage', message: 'Never persist vault data in the webview.' },
        { object: 'Math', property: 'random', message: 'Use the Rust CSPRNG.' },
      ],
      'no-restricted-globals': ['error', 'localStorage', 'sessionStorage', 'indexedDB'],
      'no-restricted-syntax': [
        'error',
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: 'Raw HTML injection is forbidden.' },
        { selector: "MemberExpression[property.name='innerHTML']", message: 'Raw HTML injection is forbidden.' },
      ],
    },
  },
);
