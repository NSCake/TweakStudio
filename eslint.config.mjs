// Whitespace hygiene only; type errors are tsc's job.
import tseslint from 'typescript-eslint';
import stylistic from '@stylistic/eslint-plugin';

export default [
    { ignores: ['dist/**', 'out/**', 'node_modules/**', 'media/**', 'test/**/*.js'] },
    {
        files: ['**/*.{ts,tsx,js,mjs,cjs}'],
        languageOptions: { parser: tseslint.parser },
        plugins: { '@stylistic': stylistic },
        rules: {
            '@stylistic/no-trailing-spaces': 'error',
            '@stylistic/eol-last': 'error',
        },
    },
];
