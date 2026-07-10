//
//  file-tree-walker.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-05-22
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';

export interface FolderNode {
    name: string;
    relPath: string;
    descendantFileCount: number;
    children: FolderNode[];
}

export interface ExtensionEntry {
    extension: string;
    fileCount: number;
    folderCount: number;
    examples: string[];
}

export interface WalkResult {
    root: FolderNode;
    extensions: ExtensionEntry[];
    cancelled: boolean;
}

export interface WalkOptions {
    rootFsPath: string;
    excludeGlobs: string[];
    progress: vscode.Progress<{ message?: string; increment?: number }>;
    token: vscode.CancellationToken;
}

/**
 * Walks the directory tree rooted at `rootFsPath`, counting files per directory
 * and reporting progress via the proportional-weight algorithm: each subdirectory
 * receives an equal share of its parent's progress slice, so the bar advances
 * monotonically and finishes at 100% regardless of tree shape.
 */
export async function walkFolder(options: WalkOptions): Promise<WalkResult> {
    const { rootFsPath, excludeGlobs, progress, token } = options;
    const matchers = excludeGlobs.map(globToRegex);
    const extMap = new Map<string, { fileCount: number; folderCount: number; examples: string[] }>();

    async function walk(dirFs: string, relPath: string, slice: number): Promise<FolderNode | null> {
        if (token.isCancellationRequested) return null;

        const displayPath = relPath || path.basename(rootFsPath);
        progress.report({ message: displayPath });

        let entries: fs.Dirent[];
        try {
            entries = await fs.promises.readdir(dirFs, { withFileTypes: true });
        } catch {
            progress.report({ increment: slice });
            return { name: path.basename(dirFs), relPath, descendantFileCount: 0, children: [] };
        }

        let directFileCount = 0;
        const subdirs: { name: string; fsPath: string; relPath: string }[] = [];

        for (const entry of entries) {
            if (entry.isSymbolicLink()) continue;
            const entryRel = relPath ? `${relPath}/${entry.name}` : entry.name;
            if (isExcluded(entryRel, matchers)) continue;

            if (entry.isDirectory()) {
                subdirs.push({ name: entry.name, fsPath: path.join(dirFs, entry.name), relPath: entryRel });
            } else if (entry.isFile()) {
                directFileCount++;
            }
        }

        let descendantFileCount = directFileCount;
        let children: FolderNode[] = [];

        if (subdirs.length === 0) {
            progress.report({ increment: slice });
        } else {
            const childSlice = slice / subdirs.length;
            for (const sub of subdirs) {
                const childNode = await walk(sub.fsPath, sub.relPath, childSlice);
                if (childNode) {
                    if (childNode.descendantFileCount > 0) children.push(childNode);
                    descendantFileCount += childNode.descendantFileCount;
                }
                if (token.isCancellationRequested) break;
            }
        }

        children.sort((a, b) => b.descendantFileCount - a.descendantFileCount);

        const name = path.basename(dirFs);
        const ext = extractFolderExtension(name);
        if (ext) {
            const e = extMap.get(ext) ?? { fileCount: 0, folderCount: 0, examples: [] };
            e.fileCount += descendantFileCount;
            e.folderCount += 1;
            if (e.examples.length < 5) e.examples.push(relPath || name);
            extMap.set(ext, e);
        }

        return { name, relPath, descendantFileCount, children };
    }

    const root = await walk(rootFsPath, '', 100);

    const extensions: ExtensionEntry[] = Array.from(extMap.entries())
        .map(([extension, data]) => ({ extension, ...data }))
        .sort((a, b) => b.fileCount - a.fileCount);

    return {
        root: root ?? { name: path.basename(rootFsPath), relPath: '', descendantFileCount: 0, children: [] },
        extensions,
        cancelled: token.isCancellationRequested,
    };
}

function extractFolderExtension(name: string): string | null {
    // Skip leading-dot files like `.git`; require an extension of word-chars only.
    const lastDot = name.lastIndexOf('.');
    if (lastDot <= 0 || lastDot === name.length - 1) return null;
    const ext = name.slice(lastDot + 1);
    if (!/^[A-Za-z0-9_]+$/.test(ext)) return null;
    return ext.toLowerCase();
}

function isExcluded(relPath: string, matchers: RegExp[]): boolean {
    for (const rx of matchers) {
        if (rx.test(relPath)) return true;
    }
    return false;
}

/**
 * Compiles a VS Code-style files.exclude glob to a regex. Handles the common cases:
 *   `**`, `**\/`, `*`, `?`, `{a,b}`, and escaping of regex metachars.
 * Not a full minimatch — sufficient for the patterns that ship in files.exclude.
 */
export function globToRegex(pattern: string): RegExp {
    let regex = '';
    let i = 0;
    while (i < pattern.length) {
        const c = pattern[i];
        if (c === '*' && pattern[i + 1] === '*') {
            if (pattern[i + 2] === '/') {
                regex += '(?:.*/)?';
                i += 3;
            } else {
                regex += '.*';
                i += 2;
            }
        } else if (c === '*') {
            regex += '[^/]*';
            i++;
        } else if (c === '?') {
            regex += '[^/]';
            i++;
        } else if ('.+^$()|\\[]'.includes(c)) {
            regex += '\\' + c;
            i++;
        } else if (c === '{') {
            const close = pattern.indexOf('}', i);
            if (close > i) {
                const inner = pattern.slice(i + 1, close);
                const parts = inner.split(',').map(p => globToRegex(p).source.slice(1, -1));
                regex += '(?:' + parts.join('|') + ')';
                i = close + 1;
            } else {
                regex += '\\{';
                i++;
            }
        } else {
            regex += c;
            i++;
        }
    }
    return new RegExp('^' + regex + '$');
}
