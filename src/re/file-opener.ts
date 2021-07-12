//
//  file-opener.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2021-07-12
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window } from 'vscode';
import { HopperFamily, IDAFamily } from '../commands';
import DocumentManager, { DisassemblerFamily } from '../document-manager';

class MessageDoc implements vscode.CustomDocument {
    constructor(readonly uri: vscode.Uri) { }
    dispose() { }
}

export class FileOpener implements vscode.CustomEditorProvider {
    private static readonly idaViewType = 'tweakstudio.ida-db';
    private static readonly hopperViewType = 'tweakstudio.hopper-doc';

    constructor(readonly family: DisassemblerFamily) { }

    public static register(context: vscode.ExtensionContext) {
        const idaRegistrar = window.registerCustomEditorProvider(
            FileOpener.idaViewType, new FileOpener(IDAFamily)
        );
        const hopperRegistrar = window.registerCustomEditorProvider(
            FileOpener.hopperViewType, new FileOpener(HopperFamily)
        );
        context.subscriptions.push(idaRegistrar);
        context.subscriptions.push(hopperRegistrar);
    }

    onDidChangeCustomDocument!: vscode.Event<vscode.CustomDocumentEditEvent<vscode.CustomDocument>>;

    async openCustomDocument(uri: vscode.Uri): Promise<vscode.CustomDocument> {
        await DocumentManager.shared.startNewClient(uri.fsPath, IDAFamily);
        return new MessageDoc(uri);
    }

    resolveCustomEditor(document: vscode.CustomDocument, webviewPanel: vscode.WebviewPanel): void | Thenable<void> {
        webviewPanel.title = 'Close me';
        webviewPanel.webview.html = 'Close me';
    }

    saveCustomDocument(document: vscode.CustomDocument, cancellation: vscode.CancellationToken): Thenable<void> {
        throw new Error('Method not implemented.');
    }
    saveCustomDocumentAs(document: vscode.CustomDocument, destination: vscode.Uri): Thenable<void> {
        throw new Error('Method not implemented.');
    }
    revertCustomDocument(document: vscode.CustomDocument, cancellation: vscode.CancellationToken): Thenable<void> {
        throw new Error('Method not implemented.');
    }
    backupCustomDocument(document: vscode.CustomDocument, context: vscode.CustomDocumentBackupContext): Thenable<vscode.CustomDocumentBackup> {
        throw new Error('Method not implemented.');
    }
}
