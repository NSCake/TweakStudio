//
//  files-exclude-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Commands } from './commands-base';
import { cmd, CmdArgs } from '../decorators/cmd-decorators';
import { walkFolder } from './lib/file-tree-walker';
import { ExcludeTreePanel } from '../panels/exclude-tree-panel';
import { ExcludeExtensionsPanel } from '../panels/exclude-extensions-panel';

export class FilesExcludeCommands extends Commands {

    @cmd('tweakstudio.workspace.excludeHeavyDirectories')
    async excludeHeavyDirectories(_args: CmdArgs) {
        const folder = await pickWorkspaceFolder();
        if (!folder) return;

        const excludeGlobs = readFilesExcludeGlobs(folder.uri);

        const result = await vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: `Scanning ${folder.name}…`,
            cancellable: true,
        }, (progress, token) => walkFolder({
            rootFsPath: folder.uri.fsPath,
            excludeGlobs,
            progress,
            token,
        }));

        if (result.cancelled) return;

        const hasTree = result.root.children.length > 0;
        const hasExts = result.extensions.length > 0;

        if (!hasTree && !hasExts) {
            vscode.window.showInformationMessage(`No directories found to exclude in ${folder.name}.`);
            return;
        }

        if (hasExts) {
            ExcludeExtensionsPanel.show(folder.uri, folder.name, result.extensions);
        }
        if (hasTree) {
            ExcludeTreePanel.show(folder.uri, folder.name, result.root);
        }
    }
}

async function pickWorkspaceFolder(): Promise<vscode.WorkspaceFolder | undefined> {
    const folders = vscode.workspace.workspaceFolders ?? [];
    if (folders.length === 0) {
        vscode.window.showErrorMessage('Open a folder in VS Code before running this command.');
        return undefined;
    }
    if (folders.length === 1) {
        return folders[0];
    }
    const picked = await vscode.window.showWorkspaceFolderPick({
        placeHolder: 'Pick a workspace folder to scan',
    });
    return picked;
}

function readFilesExcludeGlobs(folderUri: vscode.Uri): string[] {
    const cfg = vscode.workspace.getConfiguration('files', folderUri);
    const merged = cfg.get<Record<string, boolean | { when?: string }>>('exclude') ?? {};
    return Object.entries(merged).filter(([, v]) => v === true || (typeof v === 'object' && v !== null)).map(([k]) => k);
}
