//
//  exclude-message-types.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Shared between extension host and webview — no vscode/node imports allowed.

export interface FolderNodeDTO {
    name: string;
    relPath: string;
    descendantFileCount: number;
    children: FolderNodeDTO[];
}

export interface ExtensionEntryDTO {
    extension: string;
    fileCount: number;
    folderCount: number;
    examples: string[];
}

export type ExcludeTreeExtToWebview =
    | { type: 'init'; view: 'exclude-tree'; folderName: string; tree: FolderNodeDTO }
    | { type: 'applied' };

export type ExcludeExtensionsExtToWebview =
    | { type: 'init'; view: 'exclude-extensions'; folderName: string; extensions: ExtensionEntryDTO[] }
    | { type: 'applied' };

export type ExcludeWebviewToExt =
    | { type: 'ready' }
    | { type: 'apply'; patterns: string[] }
    | { type: 'cancel' };
