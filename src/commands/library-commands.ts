//
//  library-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-07-24
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { window, commands, Uri } from 'vscode';
import { Commands } from './commands-base';
import { cmd, CmdArgs } from '../decorators/cmd-decorators';
import { LibraryNode, LibraryProvider } from '../views/library-provider';
import { writeAppInfoDoc } from './lib/app-info';

export class LibraryCommands extends Commands {

    @cmd('tweakstudio.library.refresh')
    async refresh(_args: CmdArgs) {
        LibraryProvider.shared?.refresh();
    }

    @cmd('tweakstudio.library.unpack')
    async unpack(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        const ipaPath = node?.ipaPath;
        if (!ipaPath) {
            window.showErrorMessage('No IPA found for this entry');
            return;
        }

        await commands.executeCommand('tweakstudio.ipa.unpack', { uri: Uri.file(ipaPath) });
        LibraryProvider.shared?.refresh();
    }

    @cmd('tweakstudio.library.revealInFinder')
    async revealInFinder(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        if (!node?.fsPath) return;
        await commands.executeCommand('revealFileInOS', Uri.file(node.fsPath));
    }

    @cmd('tweakstudio.library.showInfo')
    async showInfo(args: CmdArgs) {
        const node = args.supplied[0] as LibraryNode | undefined;
        const appPath = node?.appPath;
        if (!appPath) {
            window.showErrorMessage('No .app bundle found for this entry');
            return;
        }

        const docPath = await writeAppInfoDoc(appPath);
        await commands.executeCommand('markdown.showPreview', Uri.file(docPath));
    }
}
