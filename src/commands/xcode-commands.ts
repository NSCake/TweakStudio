//
//  Created by Tanner Bennett on 26/08/24.
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window } from 'vscode';
import xcode_select from '../cli/xcode-select';
import { cmd, status, Commands } from 'vscode-command-kit';
import { Util } from '../util';

export class XcodeCommands extends Commands {

    private static lastSeenXcodeVersion: string | undefined;
    // private xcodeVersionBarItem: vscode.StatusBarItem;

    private static get xcodeBarItemTitle(): string {
        if (this.lastSeenXcodeVersion) {
            return `$(layers) Xcode ${this.lastSeenXcodeVersion}`
        }

        return `$(layers) Xcode —`;
    }

    private static async refreshStatusBarItem() {
        const active = await xcode_select.getSelectedApp();
        if (active) {
            this.lastSeenXcodeVersion = `${active?.version.version} (${active?.version.build})`;;
        }

        this.xcodeVersionBarItem.text = this.xcodeBarItemTitle;
    }

    @status({
        text: XcodeCommands.xcodeBarItemTitle,
        tooltip: 'Change active Xcode instance',
        command: 'tweakstudio.xcode-select',
    })
    static xcodeVersionBarItem: vscode.StatusBarItem;

    constructor() {
        super();

        // Safe to call as status bar items are created when the class is defined,
        // before Commands.init() creates this instance. Without a workspace folder,
        // xcode-select fails and the item keeps its placeholder title.
        XcodeCommands.refreshStatusBarItem().catch(() => {});
    }

    //     // Status bar item to change Xcode version
    //     const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
    //     statusBarItem.text = `$(layers) My Status Bar Item`;
    //     statusBarItem.tooltip = 'Change active Xcode instance';
    //     statusBarItem.command = 'tweakstudio.xcode-select';

    //     this.xcodeVersionBarItem = statusBarItem;
    // }

    @cmd('tweakstudio.xcode-select')
    async xcodeSelect() {
        const versions = await xcode_select.listInstalledVersions();
        if (versions.length > 0) {

            // Build a list of all Xcode versions and pre-select the active one
            const active = await xcode_select.getSelectedVersion();
            const choices = versions
                .map(x => {
                    return {
                        label: x.version.version,
                        description: x.version.build,
                        detail: x.path,
                        path: x.path,
                    };
                });

            // Show picker for available Xcode versions
            const choice = await Util.pickFrom(
                choices, { title: `Active: ${active}` }
            ).then(c => c.path); // Remove build number

            // Set the selected version
            await this.withProgress(`xcode-select -s ${choice}`, async () => {
                await xcode_select.setSelectedVersion(choice);
                await XcodeCommands.refreshStatusBarItem();
            });
        } else {
            window.showInformationMessage('Xcode not found in /Applications');
        }
    }
}
