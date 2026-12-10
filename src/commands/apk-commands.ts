//
//  apk-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { Commands, cmd, CmdArgs } from 'vscode-command-kit';
import { RecentsManager } from '../recents-manager';
import { Util } from '../util';
import {
    showRecentsQuickPick, confirmOverwrite, revealInFinder, cleanupTempDir,
} from './lib/archive-ui';
import { decodeManifest, isUnpackedApk, kDecodedManifestName, kUnpackedApkSuffix } from './lib/apk-info';
import { notifyAppUnpacked } from '../extension-api';

export class APKCommands extends Commands {
    static readonly RECENTS_APK_KEY = 'tweakstudio.recents.apk';
    private static readonly RECENTS_UNPACKED_KEY = 'tweakstudio.recents.unpackedApk';

    @cmd('tweakstudio.apk.unpack', { progress: 'Unpacking APK…' })
    async unpackAPK(args: CmdArgs) {
        const apkPath = await this.getAPKPath(args.uri);
        if (!apkPath) return;

        const unpackedPath = APKCommands.unpackedPathForAPK(apkPath);
        if (!await confirmOverwrite(unpackedPath)) return;

        try {
            await APKCommands.extractAPK(apkPath, unpackedPath);
            await Util.removeQuarantine(unpackedPath);
            await RecentsManager.addRecent(APKCommands.RECENTS_APK_KEY, apkPath);
            notifyAppUnpacked({ platform: 'android', path: unpackedPath, archivePath: apkPath });
        } catch (error: any) {
            window.showErrorMessage(`Failed to unpack APK: ${error.message}`);
        }
    }

    @cmd('tweakstudio.apk.pack', { progress: 'Packing APK…' })
    async packAPK(args: CmdArgs) {
        const unpackedPath = await this.getUnpackedPath(args.uri);
        if (!unpackedPath) return;

        const apkPath = this.apkPathForUnpacked(unpackedPath);
        if (!await confirmOverwrite(apkPath)) return;

        try {
            await this.createAPK(unpackedPath, apkPath);
            await RecentsManager.addRecent(APKCommands.RECENTS_UNPACKED_KEY, unpackedPath);
            await revealInFinder(
                apkPath, 'packed',
                'The APK is unsigned and unaligned — run zipalign and apksigner before installing it.'
            );
        } catch (error: any) {
            window.showErrorMessage(`Failed to pack APK: ${error.message}`);
        }
    }

    @cmd('tweakstudio.apk.decodeManifest', { progress: 'Decoding AndroidManifest.xml…' })
    async decodeManifestCommand(args: CmdArgs) {
        const unpackedPath = await this.getUnpackedPath(args.uri);
        if (!unpackedPath) return;

        const decodedPath = APKCommands.writeDecodedManifest(unpackedPath);
        if (!decodedPath) {
            window.showErrorMessage('Could not decode AndroidManifest.xml');
            return;
        }

        const document = await vscode.workspace.openTextDocument(Uri.file(decodedPath));
        await window.showTextDocument(document);
    }

    // Unpacking //

    /** `Foo.apk` → `Foo.unpacked`, the directory we extract into. */
    static unpackedPathForAPK(apkPath: string): string {
        const dir = path.dirname(apkPath);
        const basename = path.basename(apkPath, path.extname(apkPath));
        return path.join(dir, `${basename}${kUnpackedApkSuffix}`);
    }

    /**
     * Extract an APK, then write a readable copy of its manifest beside the
     * binary one. Static so the library view can unpack without a command.
     */
    static async extractAPK(apkPath: string, unpackedPath: string): Promise<void> {
        // -o so a partial extraction from a previous run can't stall on prompts.
        await Util.shell('unzip', ['-q', '-o', apkPath, '-d', unpackedPath]);
        this.writeDecodedManifest(unpackedPath);
    }

    /**
     * Decode the binary AndroidManifest.xml into a readable sibling file. The
     * original is left untouched so tooling that re-parses it still works.
     */
    static writeDecodedManifest(unpackedPath: string): string | undefined {
        const xml = decodeManifest(unpackedPath);
        if (!xml) return undefined;

        const decodedPath = path.join(unpackedPath, kDecodedManifestName);
        try {
            fs.writeFileSync(decodedPath, xml, 'utf8');
            return decodedPath;
        } catch {
            return undefined;
        }
    }

    // Packing //

    private apkPathForUnpacked(unpackedPath: string): string {
        const dir = path.dirname(unpackedPath);
        const basename = path.basename(unpackedPath, kUnpackedApkSuffix);
        return path.join(dir, `${basename}-repack.apk`);
    }

    /**
     * Zip an unpacked APK back up. resources.arsc must be stored uncompressed
     * for Android 11+ to map it, so it goes in as its own STORED entry; the
     * result still needs zipalign and a signature before it will install.
     */
    private async createAPK(unpackedPath: string, apkPath: string): Promise<void> {
        const tempDir = path.join(path.dirname(unpackedPath), `.${path.basename(apkPath, '.apk')}.tmp`);
        const stagedApk = path.join(tempDir, path.basename(apkPath));

        try {
            fs.mkdirSync(tempDir, { recursive: true });

            // Our own decoded manifest and info doc are artifacts, not part of
            // the app. resources.arsc is excluded here and re-added uncompressed.
            const excludes = [kDecodedManifestName, 'AppInfo.md', 'resources.arsc']
                .map(name => `-x './${name}'`)
                .join(' ');

            await Util.shell('sh', ['-c',
                `cd "${unpackedPath}" && zip -qr -X "${stagedApk}" . ${excludes}`
            ]);

            // Store resources.arsc without compression.
            if (fs.existsSync(path.join(unpackedPath, 'resources.arsc'))) {
                await Util.shell('sh', ['-c',
                    `cd "${unpackedPath}" && zip -q0 -X "${stagedApk}" resources.arsc`
                ]);
            }

            await Util.shell('mv', [stagedApk, apkPath]);
        } finally {
            cleanupTempDir(tempDir);
        }
    }

    // Path resolution //

    private async getAPKPath(uri?: Uri): Promise<string | undefined> {
        const apkUri = uri ?? await this.promptForAPKFile();
        if (!apkUri) return undefined;

        const apkPath = apkUri.fsPath;
        if (!apkPath.toLowerCase().endsWith('.apk')) {
            window.showErrorMessage('Selected file is not an APK file');
            return undefined;
        }

        return apkPath;
    }

    private async getUnpackedPath(uri?: Uri): Promise<string | undefined> {
        const dirUri = uri ?? await this.promptForUnpackedAPK();
        if (!dirUri) return undefined;

        const dirPath = dirUri.fsPath;
        if (!isUnpackedApk(dirPath)) {
            window.showErrorMessage(`Selected item is not an unpacked APK (${kUnpackedApkSuffix})`);
            return undefined;
        }

        if (!fs.existsSync(dirPath) || !fs.statSync(dirPath).isDirectory()) {
            window.showErrorMessage('Selected unpacked APK does not exist or is not a directory');
            return undefined;
        }

        return dirPath;
    }

    private async promptForAPKFile(): Promise<Uri | undefined> {
        return showRecentsQuickPick({
            recentsKey: APKCommands.RECENTS_APK_KEY,
            title: 'Select APK file to unpack',
            placeholder: 'Choose a recent APK or browse for one',
            browseLabel: 'Browse for APK...',
            recentsSectionLabel: 'Recent APKs',
            browseCallback: async () => {
                const result = await window.showOpenDialog({
                    canSelectFiles: true,
                    canSelectFolders: false,
                    canSelectMany: false,
                    filters: {
                        'APK Files': ['apk'],
                        'All Files': ['*']
                    },
                    title: 'Select APK file to unpack'
                });
                return result?.[0];
            },
            filePattern: '**/*.apk',
        });
    }

    private async promptForUnpackedAPK(): Promise<Uri | undefined> {
        return showRecentsQuickPick({
            recentsKey: APKCommands.RECENTS_UNPACKED_KEY,
            title: 'Select unpacked APK to pack',
            placeholder: 'Choose a recent unpacked APK or browse for one',
            browseLabel: 'Browse for unpacked APK...',
            recentsSectionLabel: 'Recent unpacked APKs',
            browseCallback: async () => {
                const result = await window.showOpenDialog({
                    canSelectFiles: false,
                    canSelectFolders: true,
                    canSelectMany: false,
                    title: 'Select unpacked APK to pack'
                });
                return result?.[0];
            },
            // Every APK has a manifest at its root, so it identifies the folder.
            filePattern: `**/*${kUnpackedApkSuffix}/AndroidManifest.xml`,
            resolveWorkspaceMatch: filePath => path.dirname(filePath),
        });
    }
}
