//
//  Created by Tanner Bennett on 23/10/24.
//  Copyright © 2024 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { BinaryCommand } from './binary-cmd';
import { GitHelper } from '../git/git-utils';
import config from '../config';

export class MakeCmd extends BinaryCommand {
    protected commandName = 'make';
    protected expectedBinaryPath = { inPATH: 'make' };

    static shared = new MakeCmd();

    async runLocalCI(start = 'origin/main', end = 'HEAD') {
        const git = await GitHelper.init();
        // Get current revision with VS Code Git API
        let currentRevision = await git.revParse(end);
        // Call rev-parse on `origin/main`
        let startingRevision = await git.revParse(start);

        if (!currentRevision) {
            vscode.window.showErrorMessage(`local_ci: invalid ref '${end}'`);
            return;
        }

        if (!startingRevision) {
            vscode.window.showErrorMessage(`local_ci: invalid ref '${start}'`);
            return;
        }

        // If the current revision is the same as the starting revision, we don't need to do anything
        if (currentRevision === startingRevision) {
            // Alert the user with a note
            vscode.window.showInformationMessage('local_ci: skipping: current revision matches starting revision');
            return;
        }

        await this.runCommand(
            `local_ci start_git_revision=${start} end_git_revision=${end}`,
            config.showTerminal.buildTest
        );
    }
}
