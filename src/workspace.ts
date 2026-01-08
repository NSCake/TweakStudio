/*
 * workspace.ts
 * Tweak Studio
 * 
 * Created by Tanner Bennett on 2025-06-09
 * Copyright © 2025 Tanner Bennett. All rights reserved.
 */

import { type WorkspaceFolder, workspace } from 'vscode';

/** A wrapper around `vscode.workspace` to simplify asserting a single workspace folder is open */
export default class TweakStudioWorkspace {

    public static get workspaceRoot(): string | undefined {
        return this.workspace?.uri.fsPath;
    }

    public static get workspace(): WorkspaceFolder | undefined {
        const folderOrError = this.workspaceFolderOrError();
        if (folderOrError instanceof Error) {
            return undefined;
        }

        return folderOrError;
    }

    public static workspaceRootOrThrows(): string {
        return this.workspaceFolderOrThrows().uri.fsPath;
    }

    public static workspaceFolderOrThrows(): WorkspaceFolder {
        const folderOrError = this.workspaceFolderOrError();
        if (folderOrError instanceof Error) {
            throw folderOrError;
        }

        return folderOrError;
    }

    private static workspaceFolderOrError(): WorkspaceFolder | Error {
        // Must have at least one folder
        if (!workspace.workspaceFolders || workspace.workspaceFolders.length === 0) {
            return new Error('No workspace root found');
        }
        // Must not have more than one folder
        if (workspace.workspaceFolders.length > 1) {
            return new Error('Multiple workspace roots found');
        }

        const mainWorkspace = workspace.workspaceFolders[0];

        // Checks for any mandatory files would go here
        // if (!fs.existsSync(`${mainWorkspace.uri.fsPath}/BUILD.bazel`)) {
        //     return new Error('Not a bazel workspace');
        // }

        return mainWorkspace;
    }
}
