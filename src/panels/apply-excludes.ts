//
//  apply-excludes.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';

/**
 * Merge `patterns` into the workspace-folder-scoped files.exclude setting for `folderUri`.
 * Writes to <folder>/.vscode/settings.json.
 */
export async function applyExcludesToFolder(folderUri: vscode.Uri, patterns: string[]): Promise<void> {
    const cfg = vscode.workspace.getConfiguration('files', folderUri);
    const inspect = cfg.inspect<Record<string, boolean>>('exclude');
    const folderValue: Record<string, boolean> = { ...(inspect?.workspaceFolderValue ?? {}) };
    for (const p of patterns) {
        folderValue[p] = true;
    }
    await cfg.update('exclude', folderValue, vscode.ConfigurationTarget.WorkspaceFolder);
}
