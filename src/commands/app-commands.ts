//
//  app-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2025-01-08
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//
//  Commands for unpacked apps, from the Explorer or from Cr4ckstore's App
//  Library when it's installed.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import * as fs from 'fs';
import { Commands, cmd, CmdArgs } from 'vscode-command-kit';
import { Util } from '../util';
import DocumentManager, { DisassemblerFamily } from '../document-manager';
import { HopperFamily, IDAFamily } from '../commands';
import { findMachOFiles, findAndroidBinaries, isUnpackedApk } from './lib/binary-scan';
import { TargetArgs, mainBinaryOf, targetPath } from './lib/targets';

export class AppCommands extends Commands {

    /**
     * Dump strings out of every binary in an unpacked app — Mach-O images for
     * iOS, native libraries and DEX bytecode for Android — then open search
     * scoped to the results. Returns the .strings files it wrote.
     */
    @cmd('tweakstudio.app.generateStrings', { progress: 'Generating .strings files…' })
    async generateStringsFiles(args: CmdArgs<TargetArgs>) {
        const bundlePath = await this.getUnpackedBundlePath(targetPath(args));
        if (!bundlePath) return undefined;

        const android = isUnpackedApk(bundlePath);
        const binaries = android ? findAndroidBinaries(bundlePath) : findMachOFiles(bundlePath);

        if (binaries.length === 0) {
            window.showInformationMessage(
                android
                    ? 'No native libraries or DEX files found in the unpacked APK'
                    : 'No Mach-O binaries found in .app bundle'
            );
            return [];
        }

        const stringsPaths: string[] = [];
        for (const binaryPath of binaries) {
            const stringsPath = `${binaryPath}.strings`;
            await Util.shell('sh', ['-c', `strings '${binaryPath}' > '${stringsPath}'`]);
            stringsPaths.push(stringsPath);
        }

        window.showInformationMessage(`Generated ${binaries.length} .strings file(s)`);

        // Focus search pane scoped to the bundle, filtering to *.strings files
        await vscode.commands.executeCommand('workbench.action.findInFiles', {
            filesToInclude: `${bundlePath}/**/*.strings`,
            triggerSearch: false,
        });

        return stringsPaths;
    }

    /** Opens the main binary of an .app (or a binary itself) in IDA. With nothing given, asks for a file like Open in IDA Pro. */
    @cmd('tweakstudio.app.openMainBinaryInIda')
    openMainBinaryInIda(args: CmdArgs<TargetArgs>) {
        return this.openMainBinary(args, IDAFamily, 'ida.open');
    }

    /** Opens the main binary of an .app (or a binary itself) in Hopper. With nothing given, asks for a file like Open in Hopper. */
    @cmd('tweakstudio.app.openMainBinaryInHopper')
    openMainBinaryInHopper(args: CmdArgs<TargetArgs>) {
        return this.openMainBinary(args, HopperFamily, 'hopper.open');
    }

    private async openMainBinary(args: CmdArgs<TargetArgs>, family: DisassemblerFamily, openCommand: string) {
        const target = targetPath(args);
        if (!target) {
            return vscode.commands.executeCommand(openCommand);
        }

        const binary = await mainBinaryOf(target);
        await DocumentManager.shared.startNewClient(binary, family);
        return binary;
    }

    // Path resolution //

    /** Accepts either an iOS .app bundle or an unpacked APK directory, asking for one if not given. */
    private async getUnpackedBundlePath(given?: string): Promise<string | undefined> {
        const bundlePath = given ?? (await window.showOpenDialog({
            canSelectFiles: false,
            canSelectFolders: true,
            canSelectMany: false,
            openLabel: 'Generate .strings Files',
            title: 'Select an .app bundle or unpacked APK',
        }))?.[0]?.fsPath;
        if (!bundlePath) return undefined;

        const android = isUnpackedApk(bundlePath);
        if (!android && !bundlePath.toLowerCase().endsWith('.app')) {
            window.showErrorMessage('Selected item is not an .app bundle or unpacked APK');
            return undefined;
        }

        if (!fs.existsSync(bundlePath) || !fs.statSync(bundlePath).isDirectory()) {
            window.showErrorMessage(`Selected ${android ? 'unpacked APK' : '.app bundle'} does not exist or is not a directory`);
            return undefined;
        }

        return bundlePath;
    }
}
