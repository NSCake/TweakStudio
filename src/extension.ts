//
//  extension.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2021-03-02
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

'use strict';
import * as vscode from 'vscode';
import { workspace } from 'vscode';
import HopperBootstrap from './bootstrap/hopper';
import IdaBootstrap from './bootstrap/ida';
import { Commands } from 'vscode-command-kit';
import DocumentManager from './document-manager';
import { FileOpener } from './re/file-opener';
import { Statusbar } from './status';
// Modules with @cmd handlers; Commands.init() registers every imported handler
import './commands';
import './commands/repo-commands';
import './commands/xcode-commands';
import './commands/tooling-commands';
import './commands/ipa-commands';
import './commands/apk-commands';
import './commands/explorer-commands';
import './commands/files-exclude-commands';
import './commands/library-commands';
import { LibraryProvider } from './views/library-provider';
import { registerLibraryTools } from './tools/library-tools';
import { TweakStudioApi, tweakStudioApi } from './extension-api';
import { RecentsManager } from './recents-manager';

function reloadSettings() {
    const idaPath = workspace.getConfiguration('tweakstudio.ida').get<string>('path');
    const hopperPath = workspace.getConfiguration('tweakstudio.hopper').get<string>('path');

    if (idaPath) {
        IdaBootstrap.setIDAPath(idaPath);
    }
    if (hopperPath) {
        HopperBootstrap.setHopperPath(hopperPath);
    }
}

// This method is called when your extension is activated
// Your extension is activated the very first time the command is executed
export function activate(context: vscode.ExtensionContext): TweakStudioApi {
    // Read settings
    reloadSettings();
    // Observe settings changes
    workspace.onDidChangeConfiguration(reloadSettings);

    // Initialize stuff
    RecentsManager.init(context);
    IdaBootstrap.extensionPath = context.extensionPath;
    HopperBootstrap.extensionPath = context.extensionPath;
    DocumentManager.shared.registerViews();
    DocumentManager.shared.registerDocumentProviders(context);

    // App Library activity view
    LibraryProvider.shared = new LibraryProvider();
    context.subscriptions.push(
        vscode.window.createTreeView('tweakstudio.library', {
            treeDataProvider: LibraryProvider.shared,
            showCollapseAll: true,
        })
    );
    registerLibraryTools(context);

    // GC status bar //
    Statusbar.init(context);
    // Open IDA and Hopper files with a click
    FileOpener.register(context);

    // Register commands and show their status bar items
    Commands.init(context);

    // Invoke an example command, with named args
    // vscode.commands.executeCommand('tweakstudio.convertPlist', {
    //     uri: vscode.Uri.file('/path/to/plist'),
    //     format: 'json',
    // });

    return tweakStudioApi;
}

export function deactivate(context: vscode.ExtensionContext) {
    DocumentManager.shared.shutdown();
}
