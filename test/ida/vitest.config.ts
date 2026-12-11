//
//  vitest.config.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-10
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  For the tests that need IDA Pro, which `npm test` leaves out: `npm run test:ida`
//

import path from 'path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
    resolve: {
        // The API client imports `vscode`, which only exists in the extension host
        alias: { vscode: path.join(__dirname, 'vscode-stub.ts') },
    },
    test: {
        root: path.join(__dirname, '../..'),
        include: ['test/ida/**/*.ida.ts'],
        environment: 'node',
        testTimeout: 60_000,
        hookTimeout: 300_000,
    },
});
