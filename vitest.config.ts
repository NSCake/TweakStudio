import { defineConfig, configDefaults } from 'vitest/config';

export default defineConfig({
    test: {
        // Expose `suite`/`test` as globals so the Mocha-style TDD test files run as-is.
        globals: true,
        environment: 'node',
        include: ['test/**/*.test.ts'],
        // `extension.test.ts` imports `vscode`/`../src/extension`; it needs the VS Code
        // extension host, not Vitest, so keep it out of the unit-test run.
        exclude: [...configDefaults.exclude, 'test/extension.test.ts'],
    },
});
