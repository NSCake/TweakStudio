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

export class IPACommands extends Commands {
    private static readonly RECENTS_IPA_KEY = 'tweakstudio.recents.ipa';
    private static readonly RECENTS_APP_KEY = 'tweakstudio.recents.app';

    @cmd('tweakstudio.ipa.unpack')
    async unpackIPA(args: CmdArgs) {
        const ipaPath = await this.getIPAPath(args.uri);
        if (!ipaPath) return;

        const appPath = this.getAppPathForIPA(ipaPath);
        if (!await this.confirmOverwrite(appPath, '.app bundle')) return;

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
        if (!await this.confirmOverwrite(ipaPath, 'IPA')) return;

        try {
            await this.createIPA(appPath, ipaPath);
            await RecentsManager.addRecent(IPACommands.RECENTS_APP_KEY, appPath);
            await this.revealInFinder(ipaPath, 'packed');
        } catch (error: any) {
            window.showErrorMessage(`Failed to pack .app: ${error.message}`);
        }
    }

    @cmd('tweakstudio.ipa.add')
    async addIPA(args: CmdArgs) {
        // Get storage location from settings
        const config = vscode.workspace.getConfiguration('tweakstudio.ipa');
        let storageLocation = config.get<string>('storageLocation');
        const organizeByDate = config.get<boolean>('organizeByDate') ?? true;

        if (!storageLocation) {
            const action = await window.showErrorMessage(
                'IPA storage location is not configured. Please set it in settings.',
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
            window.showErrorMessage(`IPA storage location does not exist: ${storageLocation}`);
            return;
        }

        if (!fs.statSync(storageLocation).isDirectory()) {
            window.showErrorMessage(`IPA storage location is not a directory: ${storageLocation}`);
            return;
        }

        // Get IPA paths from args or prompt user
        let sourceIpaUris: Uri[] = [];
        if (args.uri) {
            sourceIpaUris = [args.uri];
        } else {
            const selected = await this.promptForIPAsToMove();
            if (!selected || selected.length === 0) {
                return; // User cancelled
            }

            sourceIpaUris = selected;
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

        // Process each IPA file
        const movedIpaPaths: string[] = [];
        const failedIpas: string[] = [];

        for (const sourceIpaUri of sourceIpaUris) {
            const sourceIpaPath = sourceIpaUri.fsPath;
            const ipaFilename = path.basename(sourceIpaPath)
                .replace(/-repack/g, '') // Strip '-repack' to avoid confusion in library
                .replace(/-[^.]+$/, ''); // Strip server suffix (from last hyphen to file extension)

            const destinationIpaPath = path.join(destinationDir, ipaFilename);

            // Check if file already exists at destination
            if (fs.existsSync(destinationIpaPath)) {
                const overwrite = await window.showWarningMessage(
                    `${ipaFilename} already exists in the storage location. Overwrite?`,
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
                fs.renameSync(sourceIpaPath, destinationIpaPath);
                movedIpaPaths.push(destinationIpaPath);
            } catch (error: any) {
                failedIpas.push(ipaFilename);
            }
        }

        // Show results
        if (failedIpas.length > 0) {
            window.showErrorMessage(`Failed to move ${failedIpas.length} IPA(s): ${failedIpas.join(', ')}`);
        }

        if (movedIpaPaths.length === 0) {
            return; // Nothing was moved
        }

        // Ask if user wants to unpack the IPA(s)
        const choices = ['Unpack IPA(s)', 'Reveal in Finder'];
        const action = await window.showInformationMessage(
            `Successfully moved ${movedIpaPaths.length} IPA(s) to library`,
            ...choices
        );

        if (action === choices[0]) {
            // Programmatically invoke unpack command for each IPA
            for (const ipaPath of movedIpaPaths) {
                await vscode.commands.executeCommand('tweakstudio.ipa.unpack', {
                    uri: Uri.file(ipaPath)
                });
            }
        } else if (action === choices[1]) {
            // Reveal the directory or first file
            await vscode.commands.executeCommand('revealFileInOS', Uri.file(movedIpaPaths[0]));
        }
    }

    @cmd('tweakstudio.app.generateStrings')
    async generateStringsFiles(args: CmdArgs) {
        const appPath = await this.getAppPath(args.uri);
        if (!appPath) return;

        const machoFiles = this.findMachOFiles(appPath);
        if (machoFiles.length === 0) {
            window.showInformationMessage('No Mach-O binaries found in .app bundle');
            return;
        }

        for (const machoPath of machoFiles) {
            const stringsPath = `${machoPath}.strings`;
            await Util.shell('sh', ['-c', `strings '${machoPath}' > '${stringsPath}'`]);
        }

        window.showInformationMessage(`Generated ${machoFiles.length} .strings file(s)`);

        // Focus search pane scoped to the .app folder, filtering to *.strings files
        await vscode.commands.executeCommand('workbench.action.findInFiles', {
            filesToInclude: `${appPath}/**/*.strings`,
            triggerSearch: false,
        });
    }

    private findMachOFiles(dir: string): string[] {
        const results: string[] = [];

        const isMachO = (filePath: string): boolean => {
            try {
                const buf = Buffer.alloc(4);
                const fd = fs.openSync(filePath, 'r');
                const bytesRead = fs.readSync(fd, buf, 0, 4, 0);
                fs.closeSync(fd);
                if (bytesRead < 4) return false;
                const b0 = buf[0], b1 = buf[1], b2 = buf[2], b3 = buf[3];
                return (
                    (b0 === 0xCE && b1 === 0xFA && b2 === 0xED && b3 === 0xFE) || // MH_MAGIC 32-bit LE
                    (b0 === 0xFE && b1 === 0xED && b2 === 0xFA && b3 === 0xCE) || // MH_CIGAM 32-bit BE
                    (b0 === 0xCF && b1 === 0xFA && b2 === 0xED && b3 === 0xFE) || // MH_MAGIC_64 LE
                    (b0 === 0xFE && b1 === 0xED && b2 === 0xFA && b3 === 0xCF) || // MH_CIGAM_64 BE
                    (b0 === 0xCA && b1 === 0xFE && b2 === 0xBA && b3 === 0xBE) || // FAT_MAGIC
                    (b0 === 0xBE && b1 === 0xBA && b2 === 0xFE && b3 === 0xCA)    // FAT_CIGAM
                );
            } catch {
                return false;
            }
        };

        const walk = (currentDir: string) => {
            try {
                for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
                    const fullPath = path.join(currentDir, entry.name);
                    if (entry.isDirectory()) {
                        walk(fullPath);
                    } else if (entry.isFile() && isMachO(fullPath)) {
                        results.push(fullPath);
                    }
                }
            } catch { /* skip inaccessible dirs */ }
        };

        walk(dir);
        return results;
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

    // Overwrite confirmation //

    private async confirmOverwrite(targetPath: string, _itemType: string): Promise<boolean> {
        if (!fs.existsSync(targetPath)) {
            return true;
        }

        const filename = path.basename(targetPath);
        const overwrite = await window.showWarningMessage(
            `${filename} already exists. Overwrite?`,
            { modal: true },
            'Overwrite',
            'Cancel'
        );

        if (overwrite !== 'Overwrite') {
            return false;
        }

        // Remove existing item
        if (fs.statSync(targetPath).isDirectory()) {
            await Util.shell('rm', ['-rf', targetPath]);
        } else {
            fs.unlinkSync(targetPath);
        }

        return true;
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
            this.cleanupTempDir(tempDir);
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
            this.cleanupTempDir(tempDir);
        }
    }

    // Utilities //

    private cleanupTempDir(tempDir: string): void {
        if (fs.existsSync(tempDir)) {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    }

    private async revealInFinder(filePath: string, action: string): Promise<void> {
        const filename = path.basename(filePath);
        window.showInformationMessage(`Successfully ${action} to ${filename}`);
        await vscode.commands.executeCommand('revealFileInOS', Uri.file(filePath));
    }

    // Move-to-library IPA discovery //

    /**
     * Shows a quick-pick of IPAs found at the top level of the Desktop and
     * Downloads folders, ordered so the one most likely to have been just
     * downloaded, moved, or modified appears first. A title-bar button lets
     * the user browse the filesystem for an IPA instead. Supports selecting
     * multiple IPAs at once.
     */
    private async promptForIPAsToMove(): Promise<Uri[] | undefined> {
        return new Promise<Uri[] | undefined>((resolve) => {
            const quickPick = window.createQuickPick<vscode.QuickPickItem>();
            quickPick.title = 'Move IPA(s) to IPA Library';
            quickPick.placeholder = 'Select IPA(s) from your Desktop or Downloads, or browse for one…';
            quickPick.canSelectMany = true;
            quickPick.matchOnDescription = true;

            const browseButton: vscode.QuickInputButton = {
                iconPath: new vscode.ThemeIcon('folder-opened'),
                tooltip: 'Browse for IPA…'
            };
            quickPick.buttons = [browseButton];

            quickPick.items = this.discoverRecentIPAs().map(ipa => ({
                label: path.basename(ipa.path),
                description: `${ipa.source} · ${this.formatRelativeTime(ipa.recency)}`,
                detail: ipa.path,
            }));

            // Guards resolving with `undefined` from onDidHide once we've
            // committed to browsing, since the dialog result arrives later.
            let didBrowse = false;

            quickPick.onDidTriggerButton((button) => {
                if (button !== browseButton) return;
                didBrowse = true;
                quickPick.hide();
                this.browseForIPAs().then(resolve);
            });

            quickPick.onDidAccept(() => {
                const uris = quickPick.selectedItems
                    .filter(item => item.detail)
                    .map(item => Uri.file(item.detail!));
                quickPick.hide();
                resolve(uris.length > 0 ? uris : undefined);
            });

            quickPick.onDidHide(() => {
                quickPick.dispose();
                if (!didBrowse) resolve(undefined);
            });

            quickPick.show();
        });
    }

    /**
     * Enumerates `.ipa` files at the top level (non-recursive) of the Desktop
     * and Downloads folders, newest-interaction first. "Interaction" is the
     * most recent of the file's content-modification, metadata-change (e.g. a
     * move/rename), and creation times, so a freshly downloaded or just-moved
     * IPA floats to the top.
     */
    private discoverRecentIPAs(): { path: string; source: string; recency: number }[] {
        const sources = [
            { dir: path.join(os.homedir(), 'Desktop'), source: 'Desktop' },
            { dir: path.join(os.homedir(), 'Downloads'), source: 'Downloads' },
        ];

        const results: { path: string; source: string; recency: number }[] = [];

        for (const { dir, source } of sources) {
            let entries: fs.Dirent[];
            try {
                entries = fs.readdirSync(dir, { withFileTypes: true });
            } catch {
                continue; // Folder missing or inaccessible
            }

            for (const entry of entries) {
                if (!entry.isFile() || !entry.name.toLowerCase().endsWith('.ipa')) continue;

                const fullPath = path.join(dir, entry.name);
                try {
                    const stat = fs.statSync(fullPath);
                    const recency = Math.max(stat.mtimeMs, stat.ctimeMs, stat.birthtimeMs);
                    results.push({ path: fullPath, source, recency });
                } catch { /* skip unreadable files */ }
            }
        }

        results.sort((a, b) => b.recency - a.recency);
        return results;
    }

    private async browseForIPAs(): Promise<Uri[] | undefined> {
        const result = await window.showOpenDialog({
            canSelectFiles: true,
            canSelectFolders: false,
            canSelectMany: true,
            filters: {
                'IPA Files': ['ipa'],
                'All Files': ['*']
            },
            title: 'Select IPA file(s) to add to library'
        });

        return result && result.length > 0 ? result : undefined;
    }

    private formatRelativeTime(epochMs: number): string {
        const seconds = Math.max(0, Math.floor((Date.now() - epochMs) / 1000));
        const minutes = Math.floor(seconds / 60);
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);

        if (days > 30) return new Date(epochMs).toLocaleDateString();
        if (days >= 1) return `${days} day${days === 1 ? '' : 's'} ago`;
        if (hours >= 1) return `${hours} hour${hours === 1 ? '' : 's'} ago`;
        if (minutes >= 1) return `${minutes} minute${minutes === 1 ? '' : 's'} ago`;
        return 'just now';
    }

    private async promptForIPAFile(): Promise<Uri | undefined> {
        return this.showRecentsQuickPick(
            IPACommands.RECENTS_IPA_KEY,
            'Select IPA file to unpack',
            'Choose a recent IPA or browse for one',
            'Browse for IPA...',
            'Recent IPAs',
            async () => {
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
            '**/*.ipa'
        );
    }

    private async promptForAppBundle(): Promise<Uri | undefined> {
        return this.showRecentsQuickPick(
            IPACommands.RECENTS_APP_KEY,
            'Select .app bundle to pack',
            'Choose a recent .app bundle or browse for one',
            'Browse for .app Bundle...',
            'Recent .app Bundles',
            async () => {
                const result = await window.showOpenDialog({
                    canSelectFiles: false,
                    canSelectFolders: true,
                    canSelectMany: false,
                    title: 'Select .app bundle to pack'
                });
                return result?.[0];
            },
            '**/*.app/Info.plist'
        );
    }

    private async showRecentsQuickPick(
        recentsKey: string,
        title: string,
        placeholder: string,
        browseLabel: string,
        recentsSectionLabel: string,
        browseCallback: () => Promise<Uri | undefined>,
        filePattern: string
    ): Promise<Uri | undefined> {
        return new Promise<Uri | undefined>((resolve) => {
            const quickPick = window.createQuickPick<vscode.QuickPickItem>();
            quickPick.title = title;
            quickPick.placeholder = placeholder;
            quickPick.busy = true;

            const removeButton: vscode.QuickInputButton = {
                iconPath: new vscode.ThemeIcon('close'),
                tooltip: 'Remove from recents'
            };

            const updateItems = async () => {
                quickPick.busy = true;
                const recents = RecentsManager.getRecentPaths(recentsKey);
                const recentSet = new Set(recents);
                const items: vscode.QuickPickItem[] = [];

                // Add recents section
                if (recents.length > 0) {
                    items.push({ label: recentsSectionLabel, kind: vscode.QuickPickItemKind.Separator });

                    for (const recentPath of recents) {
                        const basename = path.basename(recentPath);
                        const relativePath = RecentsManager.getWorkspaceRelativePath(recentPath);

                        items.push({
                            label: basename,
                            description: relativePath ?? recentPath,
                            detail: recentPath,
                            buttons: [removeButton]
                        });
                    }
                }

                // Find all matching files in workspace
                const workspaceFiles = await vscode.workspace.findFiles(filePattern, '**/node_modules/**');

                // If searching for .app bundles (via Info.plist), extract the .app directory path
                const resolvedPaths = workspaceFiles.map(uri => {
                    if (filePattern.includes('/Info.plist')) {
                        // Remove /Info.plist to get the .app directory
                        return path.dirname(uri.fsPath);
                    }
                    return uri.fsPath;
                });

                const nonRecentFiles = resolvedPaths.filter(filePath => !recentSet.has(filePath));

                if (nonRecentFiles.length > 0) {
                    if (recents.length > 0) {
                        items.push({ label: '', kind: vscode.QuickPickItemKind.Separator });
                    }
                    items.push({ label: 'Workspace Files', kind: vscode.QuickPickItemKind.Separator });

                    for (const filePath of nonRecentFiles) {
                        const basename = path.basename(filePath);
                        const relativePath = RecentsManager.getWorkspaceRelativePath(filePath);

                        items.push({
                            label: basename,
                            description: relativePath ?? filePath,
                            detail: filePath,
                        });
                    }
                }

                items.push({ label: browseLabel, alwaysShow: true });
                quickPick.items = items;
                quickPick.busy = false;
            };

            updateItems();

            quickPick.onDidAccept(() => {
                const selected = quickPick.selectedItems[0];
                if (!selected) {
                    quickPick.hide();
                    resolve(undefined);
                    return;
                }

                if (selected.label === browseLabel) {
                    quickPick.hide();
                    browseCallback().then(resolve);
                } else {
                    quickPick.hide();
                    resolve(Uri.file(selected.detail!));
                }
            });

            quickPick.onDidTriggerItemButton(async (event) => {
                const item = event.item;
                if (item.detail) {
                    await RecentsManager.removeRecent(recentsKey, item.detail);
                    await updateItems();
                }
            });

            quickPick.onDidHide(() => {
                quickPick.dispose();
                resolve(undefined);
            });

            quickPick.show();
        });
    }
}
