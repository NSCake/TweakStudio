//
//  ipa-commands.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2025-01-08
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { Commands } from './commands-base';
import { cmd, CmdArgs } from '../decorators/cmd-decorators';
import { RecentsManager } from '../recents-manager';
import { Util } from '../util';
import {
    showRecentsQuickPick, promptForArchivesToMove, confirmOverwrite, revealInFinder, cleanupTempDir,
} from './lib/archive-ui';
import { findMachOFiles, findAndroidBinaries } from './lib/binary-scan';
import { isUnpackedApk } from './lib/apk-info';
import { LibraryProvider } from '../views/library-provider';

/** The archive types the library accepts. */
const ARCHIVE_EXTENSIONS = ['.ipa', '.apk'];

export class IPACommands extends Commands {
    private static readonly RECENTS_IPA_KEY = 'tweakstudio.recents.ipa';
    private static readonly RECENTS_APP_KEY = 'tweakstudio.recents.app';

    @cmd('tweakstudio.ipa.unpack')
    async unpackIPA(args: CmdArgs) {
        const ipaPath = await this.getIPAPath(args.uri);
        if (!ipaPath) return;

        const appPath = this.getAppPathForIPA(ipaPath);
        if (!await confirmOverwrite(appPath)) return;

        try {
            await this.extractIPA(ipaPath, appPath);
            await Util.removeQuarantine(appPath);
            await RecentsManager.addRecent(IPACommands.RECENTS_IPA_KEY, ipaPath);
        } catch (error: any) {
            window.showErrorMessage(`Failed to unpack IPA: ${error.message}`);
        }
    }

    @cmd('tweakstudio.ipa.pack')
    async packIPA(args: CmdArgs) {
        const appPath = await this.getAppPath(args.uri);
        if (!appPath) return;

        const ipaPath = this.getIPAPathForApp(appPath);
        if (!await confirmOverwrite(ipaPath)) return;

        try {
            await this.createIPA(appPath, ipaPath);
            await RecentsManager.addRecent(IPACommands.RECENTS_APP_KEY, appPath);
            await revealInFinder(ipaPath, 'packed');
        } catch (error: any) {
            window.showErrorMessage(`Failed to pack .app: ${error.message}`);
        }
    }

    /**
     * Move one or more IPAs/APKs into the app library, optionally filing them
     * under a date-based folder, then offer to unpack them.
     */
    @cmd('tweakstudio.ipa.add')
    async addArchive(args: CmdArgs) {
        // Get storage location from settings
        const config = vscode.workspace.getConfiguration('tweakstudio.ipa');
        let storageLocation = config.get<string>('storageLocation');
        const organizeByDate = config.get<boolean>('organizeByDate') ?? true;

        if (!storageLocation) {
            const action = await window.showErrorMessage(
                'App library storage location is not configured. Please set it in settings.',
                'Open Settings'
            );

            if (action === 'Open Settings') {
                await vscode.commands.executeCommand('workbench.action.openSettings', 'tweakstudio.ipa.storageLocation');
            }
            return;
        }

        // Expand tilde to home directory
        if (storageLocation.startsWith('~')) {
            storageLocation = path.join(os.homedir(), storageLocation.slice(1));
        }

        // Validate storage location exists
        if (!fs.existsSync(storageLocation)) {
            window.showErrorMessage(`App library storage location does not exist: ${storageLocation}`);
            return;
        }

        if (!fs.statSync(storageLocation).isDirectory()) {
            window.showErrorMessage(`App library storage location is not a directory: ${storageLocation}`);
            return;
        }

        // Get archive paths from args or prompt user
        let sourceUris: Uri[] = [];
        if (args.uri) {
            sourceUris = [args.uri];
        } else {
            const selected = await promptForArchivesToMove({
                title: 'Move IPA/APK(s) to App Library',
                placeholder: 'Select IPA/APK(s) from your Desktop or Downloads, or browse for one…',
                browseTooltip: 'Browse for IPA/APK…',
                browseTitle: 'Select IPA/APK file(s) to add to library',
                extensions: ARCHIVE_EXTENSIONS,
                filters: { 'App Archives': ['ipa', 'apk'] },
            });
            if (!selected || selected.length === 0) {
                return; // User cancelled
            }

            sourceUris = selected;
        }

        // Determine destination directory based on organize-by-date setting
        let destinationDir = storageLocation;
        if (organizeByDate) {
            const now = new Date();
            const year = now.getFullYear().toString();
            const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
            const month = monthNames[now.getMonth()];
            const day = now.getDate().toString();
            const dateFolder = path.join(year, `${month} ${day}`);
            destinationDir = path.join(storageLocation, dateFolder);

            // Create date-based subfolder if it doesn't exist
            if (!fs.existsSync(destinationDir)) {
                fs.mkdirSync(destinationDir, { recursive: true });
            }
        }

        // Process each archive
        const movedPaths: string[] = [];
        const failed: string[] = [];

        for (const sourceUri of sourceUris) {
            const sourcePath = sourceUri.fsPath;
            const filename = path.basename(sourcePath)
                .replace(/-repack/g, '') // Strip '-repack' to avoid confusion in library
                .replace(/-[^.]+$/, ''); // Strip server suffix (from last hyphen to file extension)

            const destinationPath = path.join(destinationDir, filename);

            // Check if file already exists at destination
            if (fs.existsSync(destinationPath)) {
                const overwrite = await window.showWarningMessage(
                    `${filename} already exists in the storage location. Overwrite?`,
                    'Overwrite',
                    'Skip',
                    'Cancel All'
                );

                if (overwrite === 'Cancel All') {
                    break;
                } else if (overwrite !== 'Overwrite') {
                    continue; // Skip this file
                }
            }

            try {
                // Move the file
                fs.renameSync(sourcePath, destinationPath);
                movedPaths.push(destinationPath);
            } catch (error: any) {
                failed.push(filename);
            }
        }

        // Show results
        if (failed.length > 0) {
            window.showErrorMessage(`Failed to move ${failed.length} archive(s): ${failed.join(', ')}`);
        }

        if (movedPaths.length === 0) {
            return; // Nothing was moved
        }

        LibraryProvider.shared?.refresh();

        // Ask if user wants to unpack what we just moved
        const choices = ['Unpack', 'Reveal in Finder'];
        const action = await window.showInformationMessage(
            `Successfully moved ${movedPaths.length} app(s) to library`,
            ...choices
        );

        if (action === choices[0]) {
            // Each archive routes to the unpack command for its format
            for (const archivePath of movedPaths) {
                const command = archivePath.toLowerCase().endsWith('.apk')
                    ? 'tweakstudio.apk.unpack'
                    : 'tweakstudio.ipa.unpack';
                await vscode.commands.executeCommand(command, { uri: Uri.file(archivePath) });
            }
            LibraryProvider.shared?.refresh();
        } else if (action === choices[1]) {
            // Reveal the directory or first file
            await vscode.commands.executeCommand('revealFileInOS', Uri.file(movedPaths[0]));
        }
    }

    /**
     * Dump strings out of every binary in an unpacked app — Mach-O images for
     * iOS, native libraries and DEX bytecode for Android — then open search
     * scoped to the results.
     */
    @cmd('tweakstudio.app.generateStrings')
    async generateStringsFiles(args: CmdArgs) {
        const bundlePath = await this.getUnpackedBundlePath(args.uri);
        if (!bundlePath) return;

        const android = isUnpackedApk(bundlePath);
        const binaries = android ? findAndroidBinaries(bundlePath) : findMachOFiles(bundlePath);

        if (binaries.length === 0) {
            window.showInformationMessage(
                android
                    ? 'No native libraries or DEX files found in the unpacked APK'
                    : 'No Mach-O binaries found in .app bundle'
            );
            return;
        }

        for (const binaryPath of binaries) {
            const stringsPath = `${binaryPath}.strings`;
            await Util.shell('sh', ['-c', `strings '${binaryPath}' > '${stringsPath}'`]);
        }

        window.showInformationMessage(`Generated ${binaries.length} .strings file(s)`);

        // Focus search pane scoped to the bundle, filtering to *.strings files
        await vscode.commands.executeCommand('workbench.action.findInFiles', {
            filesToInclude: `${bundlePath}/**/*.strings`,
            triggerSearch: false,
        });
    }

    // Path resolution //

    private async getIPAPath(uri?: Uri): Promise<string | undefined> {
        const ipaUri = uri ?? await this.promptForIPAFile();
        if (!ipaUri) return undefined;

        const ipaPath = ipaUri.fsPath;
        if (!ipaPath.toLowerCase().endsWith('.ipa')) {
            window.showErrorMessage('Selected file is not an IPA file');
            return undefined;
        }

        return ipaPath;
    }

    private async getAppPath(uri?: Uri): Promise<string | undefined> {
        const appUri = uri ?? await this.promptForAppBundle();
        if (!appUri) return undefined;

        const appPath = appUri.fsPath;
        if (!appPath.toLowerCase().endsWith('.app')) {
            window.showErrorMessage('Selected item is not an .app bundle');
            return undefined;
        }

        if (!fs.existsSync(appPath) || !fs.statSync(appPath).isDirectory()) {
            window.showErrorMessage('Selected .app bundle does not exist or is not a directory');
            return undefined;
        }

        return appPath;
    }

    /** Accepts either an iOS .app bundle or an unpacked APK directory. */
    private async getUnpackedBundlePath(uri?: Uri): Promise<string | undefined> {
        if (uri && isUnpackedApk(uri.fsPath)) {
            if (!fs.existsSync(uri.fsPath) || !fs.statSync(uri.fsPath).isDirectory()) {
                window.showErrorMessage('Selected unpacked APK does not exist or is not a directory');
                return undefined;
            }
            return uri.fsPath;
        }

        return this.getAppPath(uri);
    }

    private getAppPathForIPA(ipaPath: string): string {
        const ipaDir = path.dirname(ipaPath);
        const ipaBasename = path.basename(ipaPath, '.ipa');
        return path.join(ipaDir, `${ipaBasename}.app`);
    }

    private getIPAPathForApp(appPath: string): string {
        const appDir = path.dirname(appPath);
        const appBasename = path.basename(appPath, '.app');
        return path.join(appDir, `${appBasename}-repack.ipa`);
    }

    // IPA extraction //

    private async extractIPA(ipaPath: string, appPath: string): Promise<void> {
        const ipaDir = path.dirname(ipaPath);
        const ipaBasename = path.basename(ipaPath, '.ipa');
        const tempDir = path.join(ipaDir, `.${ipaBasename}.tmp`);

        try {
            await Util.shell('unzip', ['-q', ipaPath, '-d', tempDir]);
            const extractedAppPath = await this.findAppInPayload(tempDir);
            await Util.shell('mv', [extractedAppPath, appPath]);
        } finally {
            cleanupTempDir(tempDir);
        }
    }

    private async findAppInPayload(tempDir: string): Promise<string> {
        const payloadDir = path.join(tempDir, 'Payload');

        if (!fs.existsSync(payloadDir)) {
            throw new Error('Invalid IPA: No Payload directory found');
        }

        const entries = fs.readdirSync(payloadDir);
        const appEntry = entries.find(e => e.endsWith('.app'));

        if (!appEntry) {
            throw new Error('Invalid IPA: No .app bundle found in Payload');
        }

        return path.join(payloadDir, appEntry);
    }

    // IPA creation //

    private async createIPA(appPath: string, ipaPath: string): Promise<void> {
        const appDir = path.dirname(appPath);
        const ipaBasename = path.basename(ipaPath, '.ipa');
        const tempDir = path.join(appDir, `.${ipaBasename}.tmp`);
        const payloadDir = path.join(tempDir, 'Payload');

        try {
            fs.mkdirSync(payloadDir, { recursive: true });
            await Util.shell('cp', ['-R', appPath, payloadDir]);
            await Util.shell('sh', ['-c', `cd "${tempDir}" && zip -qr "${ipaPath}" Payload`]);
        } finally {
            cleanupTempDir(tempDir);
        }
    }

    // Prompts //

    private async promptForIPAFile(): Promise<Uri | undefined> {
        return showRecentsQuickPick({
            recentsKey: IPACommands.RECENTS_IPA_KEY,
            title: 'Select IPA file to unpack',
            placeholder: 'Choose a recent IPA or browse for one',
            browseLabel: 'Browse for IPA...',
            recentsSectionLabel: 'Recent IPAs',
            browseCallback: async () => {
                const result = await window.showOpenDialog({
                    canSelectFiles: true,
                    canSelectFolders: false,
                    canSelectMany: false,
                    filters: {
                        'IPA Files': ['ipa'],
                        'All Files': ['*']
                    },
                    title: 'Select IPA file to unpack'
                });
                return result?.[0];
            },
            filePattern: '**/*.ipa',
        });
    }

    private async promptForAppBundle(): Promise<Uri | undefined> {
        return showRecentsQuickPick({
            recentsKey: IPACommands.RECENTS_APP_KEY,
            title: 'Select .app bundle to pack',
            placeholder: 'Choose a recent .app bundle or browse for one',
            browseLabel: 'Browse for .app Bundle...',
            recentsSectionLabel: 'Recent .app Bundles',
            browseCallback: async () => {
                const result = await window.showOpenDialog({
                    canSelectFiles: false,
                    canSelectFolders: true,
                    canSelectMany: false,
                    title: 'Select .app bundle to pack'
                });
                return result?.[0];
            },
            // Every bundle has an Info.plist at its root, so it identifies the folder.
            filePattern: '**/*.app/Info.plist',
            resolveWorkspaceMatch: filePath => path.dirname(filePath),
        });
    }
}
