//
//  archive-ui.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Shared pickers and prompts for app archives (.ipa/.apk) and their unpacked
//  forms, so the IPA and APK commands present the same affordances.
//

import * as vscode from 'vscode';
import { Uri, window } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { RecentsManager } from '../../recents-manager';
import { Util } from '../../util';

/** A candidate archive discovered on the Desktop or in Downloads. */
export interface DiscoveredArchive {
    path: string;
    source: string;
    recency: number;
}

/**
 * Enumerate files with any of `extensions` at the top level (non-recursive) of
 * the Desktop and Downloads folders, newest-interaction first. "Interaction" is
 * the most recent of the file's content-modification, metadata-change (e.g. a
 * move/rename), and creation times, so a freshly downloaded or just-moved
 * archive floats to the top.
 */
export function discoverRecentArchives(extensions: string[]): DiscoveredArchive[] {
    const sources = [
        { dir: path.join(os.homedir(), 'Desktop'), source: 'Desktop' },
        { dir: path.join(os.homedir(), 'Downloads'), source: 'Downloads' },
    ];

    const results: DiscoveredArchive[] = [];

    for (const { dir, source } of sources) {
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch {
            continue; // Folder missing or inaccessible
        }

        for (const entry of entries) {
            const lower = entry.name.toLowerCase();
            if (!entry.isFile() || !extensions.some(ext => lower.endsWith(ext))) continue;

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

export function formatRelativeTime(epochMs: number): string {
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

/**
 * Show a quick-pick of archives found at the top level of the Desktop and
 * Downloads folders, most-recently-touched first. A title-bar button lets the
 * user browse the filesystem instead. Supports selecting several at once.
 */
export function promptForArchivesToMove(options: {
    title: string;
    placeholder: string;
    browseTooltip: string;
    browseTitle: string;
    /** Lowercase extensions including the dot, e.g. ['.ipa', '.apk']. */
    extensions: string[];
    /** Label → extensions, for the browse dialog's file filters. */
    filters: { [label: string]: string[] };
}): Promise<Uri[] | undefined> {
    return new Promise<Uri[] | undefined>((resolve) => {
        const quickPick = window.createQuickPick<vscode.QuickPickItem>();
        quickPick.title = options.title;
        quickPick.placeholder = options.placeholder;
        quickPick.canSelectMany = true;
        quickPick.matchOnDescription = true;

        const browseButton: vscode.QuickInputButton = {
            iconPath: new vscode.ThemeIcon('folder-opened'),
            tooltip: options.browseTooltip
        };
        quickPick.buttons = [browseButton];

        quickPick.items = discoverRecentArchives(options.extensions).map(archive => ({
            label: path.basename(archive.path),
            description: `${archive.source} · ${formatRelativeTime(archive.recency)}`,
            detail: archive.path,
        }));

        const browse = async (): Promise<Uri[] | undefined> => {
            const result = await window.showOpenDialog({
                canSelectFiles: true,
                canSelectFolders: false,
                canSelectMany: true,
                filters: { ...options.filters, 'All Files': ['*'] },
                title: options.browseTitle
            });
            return result && result.length > 0 ? result : undefined;
        };

        // Guards resolving with `undefined` from onDidHide once we've
        // committed to browsing, since the dialog result arrives later.
        let didBrowse = false;

        quickPick.onDidTriggerButton((button) => {
            if (button !== browseButton) return;
            didBrowse = true;
            quickPick.hide();
            browse().then(resolve);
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
 * Show a quick-pick of recently used paths plus matching workspace files,
 * with a trailing "browse" entry. Recents can be removed inline.
 */
export function showRecentsQuickPick(options: {
    recentsKey: string;
    title: string;
    placeholder: string;
    browseLabel: string;
    recentsSectionLabel: string;
    browseCallback: () => Promise<Uri | undefined>;
    /** Glob used to surface matching files already open in the workspace. */
    filePattern: string;
    /**
     * Trims a workspace match down to the item the caller wants — e.g. mapping
     * `Foo.app/Info.plist` back to `Foo.app`. Defaults to identity.
     */
    resolveWorkspaceMatch?: (fsPath: string) => string;
}): Promise<Uri | undefined> {
    return new Promise<Uri | undefined>((resolve) => {
        const quickPick = window.createQuickPick<vscode.QuickPickItem>();
        quickPick.title = options.title;
        quickPick.placeholder = options.placeholder;
        quickPick.busy = true;

        const removeButton: vscode.QuickInputButton = {
            iconPath: new vscode.ThemeIcon('close'),
            tooltip: 'Remove from recents'
        };

        const updateItems = async () => {
            quickPick.busy = true;
            const recents = RecentsManager.getRecentPaths(options.recentsKey);
            const recentSet = new Set(recents);
            const items: vscode.QuickPickItem[] = [];

            // Add recents section
            if (recents.length > 0) {
                items.push({ label: options.recentsSectionLabel, kind: vscode.QuickPickItemKind.Separator });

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
            const workspaceFiles = await vscode.workspace.findFiles(options.filePattern, '**/node_modules/**');
            const resolveMatch = options.resolveWorkspaceMatch ?? ((p: string) => p);
            const resolvedPaths = workspaceFiles.map(uri => resolveMatch(uri.fsPath));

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

            items.push({ label: options.browseLabel, alwaysShow: true });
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

            if (selected.label === options.browseLabel) {
                quickPick.hide();
                options.browseCallback().then(resolve);
            } else {
                quickPick.hide();
                resolve(Uri.file(selected.detail!));
            }
        });

        quickPick.onDidTriggerItemButton(async (event) => {
            const item = event.item;
            if (item.detail) {
                await RecentsManager.removeRecent(options.recentsKey, item.detail);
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

/**
 * Prompt before clobbering an existing file or directory, removing it when the
 * user agrees. Returns false if they declined.
 */
export async function confirmOverwrite(targetPath: string): Promise<boolean> {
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

/** Announce a finished operation and reveal its output in Finder. */
export async function revealInFinder(filePath: string, action: string, note?: string): Promise<void> {
    const filename = path.basename(filePath);
    window.showInformationMessage(`Successfully ${action} to ${filename}${note ? `. ${note}` : ''}`);
    await vscode.commands.executeCommand('revealFileInOS', Uri.file(filePath));
}

/** Remove a temp directory, ignoring errors. */
export function cleanupTempDir(tempDir: string): void {
    if (fs.existsSync(tempDir)) {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}
