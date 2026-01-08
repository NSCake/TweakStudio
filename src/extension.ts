//
//  extension.ts
//  Tweak Studio
//  
//  Created by Tanner Bennett on 2021-03-02
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

'use strict';
import * as vscode from 'vscode';
import { workspace, commands } from 'vscode';
import HopperBootstrap from './bootstrap/hopper';
import IdaBootstrap from './bootstrap/ida';
import { Commands } from './commands';
import DocumentManager from './document-manager';
import { Statusbar } from './status';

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
export function activate(context: vscode.ExtensionContext) {
    // Read settings
    reloadSettings();
    // Observe settings changes
    workspace.onDidChangeConfiguration(reloadSettings);
    
    // Initialize stuff
    IdaBootstrap.extensionPath = context.extensionPath;
    HopperBootstrap.extensionPath = context.extensionPath;
    DocumentManager.shared.registerViews();
    DocumentManager.shared.registerDocumentProviders(context);
    
    // GC status bar //
    Statusbar.init(context);

    // Register commands
    Commands.init(context);
}

export function deactivate(context: vscode.ExtensionContext) {
    DocumentManager.shared.shutdown();
}
