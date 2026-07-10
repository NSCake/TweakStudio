//
//  exclude-extensions-panel.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Commands } from '../commands/commands-base';
import { buildWebviewHtml } from './webview-utils';
import { applyExcludesToFolder } from './apply-excludes';
import { ExcludeExtensionsExtToWebview, ExcludeWebviewToExt, ExtensionEntryDTO } from './exclude-message-types';

export class ExcludeExtensionsPanel {
    private static panels = new Map<string, ExcludeExtensionsPanel>();

    private readonly panel: vscode.WebviewPanel;

    private constructor(
        private readonly folderUri: vscode.Uri,
        private readonly folderName: string,
        private readonly extensions: ExtensionEntryDTO[],
    ) {
        const context = Commands.context;

        this.panel = vscode.window.createWebviewPanel(
            'tweakstudio.excludeExtensions',
            `Exclude Folder Extensions — ${folderName}`,
            vscode.ViewColumn.Two,
            {
                enableScripts: true,
                retainContextWhenHidden: true,
                localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, 'dist')],
            },
        );

        this.panel.webview.html = buildWebviewHtml(
            this.panel,
            context.extensionUri,
            `Exclude Folder Extensions — ${folderName}`,
        );

        this.panel.onDidDispose(() => {
            ExcludeExtensionsPanel.panels.delete(folderUri.fsPath);
        });

        this.panel.webview.onDidReceiveMessage(async (message: ExcludeWebviewToExt) => {
            if (message.type === 'ready') {
                this.send({ type: 'init', view: 'exclude-extensions', folderName, extensions });
            } else if (message.type === 'apply') {
                try {
                    await applyExcludesToFolder(folderUri, message.patterns);
                    this.send({ type: 'applied' });
                    vscode.window.showInformationMessage(
                        `Added ${message.patterns.length} extension glob${message.patterns.length === 1 ? '' : 's'} to files.exclude in ${folderName}.`,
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

    static show(folderUri: vscode.Uri, folderName: string, extensions: ExtensionEntryDTO[]): void {
        const key = folderUri.fsPath;
        const existing = ExcludeExtensionsPanel.panels.get(key);
        if (existing) {
            existing.panel.reveal();
            return;
        }
        const instance = new ExcludeExtensionsPanel(folderUri, folderName, extensions);
        ExcludeExtensionsPanel.panels.set(key, instance);
    }

    private send(message: ExcludeExtensionsExtToWebview): void {
        this.panel.webview.postMessage(message);
    }
}
