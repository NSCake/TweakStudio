//
//  Created by Tanner Bennett on 28/07/24.
//  Copyright © 2024 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window } from 'vscode';
import { cmd } from '../decorators/cmd-decorators';
import { Commands } from './commands-base';
import { Util } from '../util';

export class RepoCommands extends Commands {

    @cmd('tweakstudio.open-selected-files-in-text')
    async openFilesInCurrentLineOrSelectedText() {
        const lineOrSelection = window.activeTextEditor?.document.getText(
            window.activeTextEditor.selection.isEmpty
                ? window.activeTextEditor.document.lineAt(window.activeTextEditor.selection.active.line).range
                : window.activeTextEditor.selection
        );

        if (!lineOrSelection) {
            throw new Error('No text selected or active line');
        }

        // Parse files from selection
        const files = Util.filesFromLineOrSelection(lineOrSelection);
        for (const file of files) {
            // Open each file as if it were a relative file path with a line number
            await vscode.commands.executeCommand('workbench.action.quickOpen', file);
        }
    }
}
