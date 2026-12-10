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
import { Commands } from './commands/commands-base';
import DocumentManager from './document-manager';
import { Statusbar } from './status';
// import { OnboardingCommands } from './commands/onboarding-commands';  // TODO: Fix after resolving flow dependencies
import { RepoCommands } from './commands/repo-commands';
import { SwiftCommands } from './commands/swift-commands';
import { XcodeCommands } from './commands/xcode-commands';
import { ToolingCommands } from './commands/tooling-commands';
import { IPACommands } from './commands/ipa-commands';
import { APKCommands } from './commands/apk-commands';
import { ExplorerCommands } from './commands/explorer-commands';
import { FilesExcludeCommands } from './commands/files-exclude-commands';
import { LibraryCommands } from './commands/library-commands';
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

const kCommandTypes: (new (...args: any[]) => any)[] = [
    RepoCommands,
    SwiftCommands,
    ToolingCommands,
    XcodeCommands,
    IPACommands,
    APKCommands,
    ExplorerCommands,
    FilesExcludeCommands,
    LibraryCommands,
];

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

    // Register static status bar items associated with commands
    for (const item of Commands.statusBarItems) {
        item.show();
        context.subscriptions.push(item);
    }

    // GC status bar //
    Statusbar.init(context);

    // Register commands
    Commands.init(context);
    for (const ctor of kCommandTypes) {
        const cmd: Commands = new ctor();
        Commands.commandsRegistry.push(cmd);
    }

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
