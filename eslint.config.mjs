import tseslint from 'typescript-eslint';

export default tseslint.config(
  ...tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/no-explicit-any': 'warn',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      'no-control-regex': 'warn',
    },
  },
  {
    // Patterns the AGENT wrote never reach picomatch: it backtracks without
    // bound on extglob and brace patterns (measured on 4.0.7), and
    // a hook that does not return fails open (node9Firewall#509). The jail and
    // the file gate match them with shell/glob-match.ts.
    files: ['packages/policy-engine/src/shell/**', 'packages/policy-engine/src/files/**'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: [
            {
              name: 'picomatch',
              message:
                'Agent-written patterns go through shell/glob-match.ts (compileGlob), never picomatch.',
            },
          ],
        },
      ],
    },
  },
  {
    ignores: [
      // The GitHub Action's gate/comment script: plain CommonJS run by `node`
      // from action.yml, outside the TS build. Covered by its own selftest
      // (src/__tests__/action-comment.integration.test.ts).
      'comment.js',
      // The Action's upload script, same shape; covered by
      // src/__tests__/action-upload.test.ts.
      'upload.js',
      'resolve-version.js',
      'dist/**',
      'node_modules/**',
      'coverage/**',
      'scripts/**',
      // Claude Code worktrees (parallel agent sessions) are full repo copies —
      // linting them from the parent repo trips "multiple TSConfigRootDirs"
      // and duplicates every finding. They lint themselves from inside.
      '.claude/worktrees/**',
      // The policy-engine workspace has its own build output. Lint runs
      // from inside the package; the parent shouldn't reach into dist/.
      'packages/**/dist/**',
      'packages/**/node_modules/**',
    ],
  }
);
