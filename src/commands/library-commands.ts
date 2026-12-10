//
//  library-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-07-24
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window, commands, Uri } from 'vscode';
import { Commands, cmd, CmdArgs } from 'vscode-command-kit';
import { LibraryNode, LibraryProvider } from '../views/library-provider';
import { gatherAppInfo, writeAppInfoDoc } from './lib/app-info';
import { gatherApkInfo, writeApkInfoDoc } from './lib/apk-info';
import { inspectorInfoSections } from '../extension-api';

export class LibraryCommands extends Commands {

    @cmd('tweakstudio.library.refresh')
    async refresh(_args: CmdArgs) {
        LibraryProvider.shared?.refresh();
    }

    @cmd('tweakstudio.library.unpack', { progress: 'Unpacking…' })
    async unpack(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        const archivePath = node?.archivePath;
        if (!archivePath) {
            window.showErrorMessage('No IPA or APK found for this entry');
            return;
        }

        const command = node?.platform === 'android'
            ? 'tweakstudio.apk.unpack'
            : 'tweakstudio.ipa.unpack';

        await commands.executeCommand(command, { uri: Uri.file(archivePath) });
        LibraryProvider.shared?.refresh();
    }

    @cmd('tweakstudio.library.revealInFinder')
    async revealInFinder(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        if (!node?.fsPath) return;
        await commands.executeCommand('revealFileInOS', Uri.file(node.fsPath));
    }

    @cmd('tweakstudio.library.showInfo', { progress: 'Gathering app info…' })
    async showInfo(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        const appPath = node?.appPath;
        if (!appPath) {
            window.showErrorMessage('No unpacked app found for this entry');
            return;
        }

        let docPath: string;
        if (node?.platform === 'android') {
            // The archive is only needed on Android, to spot v2/v3 signatures.
            const apk = await gatherApkInfo(appPath, node.archivePath);
            const sections = await inspectorInfoSections({ platform: 'android', path: appPath, archivePath: node.archivePath });
            docPath = writeApkInfoDoc(apk, sections);
        } else {
            const app = await gatherAppInfo(appPath);
            const sections = await inspectorInfoSections({
                platform: 'ios', path: appPath, archivePath: node?.archivePath, mainBinaryPath: app.mainBinaryPath,
            });
            docPath = writeAppInfoDoc(app, sections);
        }

        await commands.executeCommand('markdown.showPreview', Uri.file(docPath));
    }
}
