//
//  recents-manager.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2025-01-08
//  Copyright © 2025 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';

interface RecentItem {
    path: string;
    timestamp: number;
}

export class RecentsManager {
    private static context: vscode.ExtensionContext;
    private static readonly MAX_RECENTS = 10;

    static init(context: vscode.ExtensionContext) {
        this.context = context;
    }

    private static getRecents(key: string): RecentItem[] {
        return this.context.workspaceState.get<RecentItem[]>(key, []);
    }

    private static async setRecents(key: string, items: RecentItem[]): Promise<void> {
        await this.context.workspaceState.update(key, items);
    }

    /** Add a path to recents, removing duplicates and limiting to MAX_RECENTS */
    static async addRecent(key: string, filePath: string): Promise<void> {
        const recents = this.getRecents(key);

        // Remove existing entry if present
        const filtered = recents.filter(item => item.path !== filePath);

        // Add to front with current timestamp
        filtered.unshift({ path: filePath, timestamp: Date.now() });

        // Keep only MAX_RECENTS items
        const limited = filtered.slice(0, this.MAX_RECENTS);

        await this.setRecents(key, limited);
    }

    /** Get all recent paths, filtering out non-existent files */
    static getRecentPaths(key: string): string[] {
        const recents = this.getRecents(key);

        // Filter out paths that no longer exist
        const existingPaths = recents
            .filter(item => fs.existsSync(item.path))
            .map(item => item.path);

        // If we filtered any out, update storage
        if (existingPaths.length !== recents.length) {
            const validItems = recents.filter(item => fs.existsSync(item.path));
            this.setRecents(key, validItems).catch(err => {
                console.error('Failed to update recents:', err);
            });
        }

        return existingPaths;
    }

    /** Remove a specific path from recents */
    static async removeRecent(key: string, filePath: string): Promise<void> {
        const recents = this.getRecents(key);
        const filtered = recents.filter(item => item.path !== filePath);
        await this.setRecents(key, filtered);
    }

    /** Get workspace-relative path for display */
    static getWorkspaceRelativePath(filePath: string): string | undefined {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders) {
            return undefined;
        }

        for (const folder of workspaceFolders) {
            const folderPath = folder.uri.fsPath;
            if (filePath.startsWith(folderPath)) {
                return path.relative(folderPath, filePath);
            }
        }

        return undefined;
    }
}
