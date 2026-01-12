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

            if (!result || result.length === 0) {
                return; // User cancelled
            }

            sourceIpaUris = result;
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
            const ipaFilename = path.basename(sourceIpaPath);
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
            await this.shell('rm', ['-rf', targetPath]);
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
            await this.shell('unzip', ['-q', ipaPath, '-d', tempDir]);
            const extractedAppPath = await this.findAppInPayload(tempDir);
            await this.shell('mv', [extractedAppPath, appPath]);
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
            await this.shell('cp', ['-R', appPath, payloadDir]);
            await this.shell('sh', ['-c', `cd "${tempDir}" && zip -qr "${ipaPath}" Payload`]);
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

    private async shell(command: string, args: string[]): Promise<void> {
        return new Promise((resolve, reject) => {
            const { spawn } = require('child_process');
            const proc = spawn(command, args);

            let stderr = '';

            proc.stderr.on('data', (data: Buffer) => {
                stderr += data.toString();
            });

            proc.on('close', (code: number) => {
                if (code === 0) {
                    resolve();
                } else {
                    reject(new Error(stderr || `Command failed with exit code ${code}`));
                }
            });

            proc.on('error', (err: Error) => {
                reject(err);
            });
        });
    }
}
