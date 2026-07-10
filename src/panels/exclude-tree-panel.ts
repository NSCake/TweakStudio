//
//  exclude-tree-panel.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Commands } from '../commands/commands-base';
import { buildWebviewHtml } from './webview-utils';
import { applyExcludesToFolder } from './apply-excludes';
import { ExcludeTreeExtToWebview, ExcludeWebviewToExt, FolderNodeDTO } from './exclude-message-types';

export class ExcludeTreePanel {
    private static panels = new Map<string, ExcludeTreePanel>();

    private readonly panel: vscode.WebviewPanel;

    private constructor(
        private readonly folderUri: vscode.Uri,
        private readonly folderName: string,
        private readonly tree: FolderNodeDTO,
    ) {
        const context = Commands.context;

        this.panel = vscode.window.createWebviewPanel(
            'tweakstudio.excludeTree',
            `Exclude Heavy Directories — ${folderName}`,
            vscode.ViewColumn.One,
            {
                enableScripts: true,
                retainContextWhenHidden: true,
                localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, 'dist')],
            },
        );

        this.panel.webview.html = buildWebviewHtml(
            this.panel,
            context.extensionUri,
            `Exclude Heavy Directories — ${folderName}`,
        );

        this.panel.onDidDispose(() => {
            ExcludeTreePanel.panels.delete(folderUri.fsPath);
        });

        this.panel.webview.onDidReceiveMessage(async (message: ExcludeWebviewToExt) => {
            if (message.type === 'ready') {
                this.send({ type: 'init', view: 'exclude-tree', folderName, tree });
            } else if (message.type === 'apply') {
                try {
                    await applyExcludesToFolder(folderUri, message.patterns);
                    this.send({ type: 'applied' });
                    vscode.window.showInformationMessage(
                        `Added ${message.patterns.length} entr${message.patterns.length === 1 ? 'y' : 'ies'} to files.exclude in ${folderName}.`,
                    );
                    this.panel.dispose();
                } catch (e: any) {
                    vscode.window.showErrorMessage(`Failed to update files.exclude: ${e.message ?? e}`);
                }
            } else if (message.type === 'cancel') {
                this.panel.dispose();
            }
        });
    }

    static show(folderUri: vscode.Uri, folderName: string, tree: FolderNodeDTO): void {
        const key = folderUri.fsPath;
        const existing = ExcludeTreePanel.panels.get(key);
        if (existing) {
            existing.panel.reveal();
            return;
        }
        const instance = new ExcludeTreePanel(folderUri, folderName, tree);
        ExcludeTreePanel.panels.set(key, instance);
    }

    private send(message: ExcludeTreeExtToWebview): void {
        this.panel.webview.postMessage(message);
    }
}
