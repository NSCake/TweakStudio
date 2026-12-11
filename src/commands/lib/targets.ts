//
//  targets.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-10
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Working out which file or bundle a command was run on, whether from the
//  Explorer, from a row in Cr4ckstore's App Library, or from code.
//

import { Uri } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { execFile } from 'child_process';
import { CmdArgs } from 'vscode-command-kit';

/**
 * Named arguments that identify a file or bundle: a `Uri`, an absolute or `~`
 * path, or a Cr4ckstore App Library row.
 */
export interface TargetArgs {
    uri?: unknown;
    path?: unknown;
    node?: unknown;
}

/**
 * The path `value` stands for: a `Uri`, a path or `file://` URI string,
 * serialized `Uri` components, or a Cr4ckstore App Library row — a
 * `LibraryItem`, which has the `path` of the file or folder it stands for.
 */
function fsPathOf(value: unknown): string | undefined {
    if (value instanceof Uri) return value.fsPath;
    if (typeof value === 'string') {
        if (!value) return undefined;
        if (/^[a-z][\w+.-]*:\/\//i.test(value)) return Uri.parse(value).fsPath;
        return path.resolve(value.replace(/^~(?=$|\/)/, os.homedir()));
    }
    if (value && typeof value === 'object') {
        const object = value as { fsPath?: unknown; scheme?: unknown; path?: unknown };
        if (typeof object.fsPath === 'string') return object.fsPath;
        if (typeof object.scheme === 'string' && typeof object.path === 'string') {
            return Uri.from(object as Uri).fsPath;
        }
        if (typeof object.path === 'string') return fsPathOf(object.path);
    }
    return undefined;
}

/**
 * The path a command was run on: the Explorer item or Cr4ckstore App Library
 * row its menu was opened on, or a named `uri`, `path` or `node` argument.
 */
export function targetPath(args: CmdArgs<TargetArgs>): string | undefined {
    for (const value of [args.uri, args.path, args.node, args.supplied[0]]) {
        const found = fsPathOf(value);
        if (found) return found;
    }
    return undefined;
}

/** A string value from a plist, via `plutil`. */
function plistString(plistPath: string, key: string): Promise<string | undefined> {
    return new Promise(resolve => {
        execFile('plutil', ['-extract', key, 'raw', '-o', '-', plistPath], (error, stdout) => {
            resolve(error ? undefined : stdout.trim() || undefined);
        });
    });
}

/**
 * The executable to open for `target`: the file itself, or the
 * CFBundleExecutable of an .app or .framework bundle.
 */
export async function mainBinaryOf(target: string): Promise<string> {
    if (!fs.existsSync(target)) {
        throw new Error(`${path.basename(target)} does not exist`);
    }
    if (!fs.statSync(target).isDirectory()) return target;

    // iOS bundles keep Info.plist and the executable at the root; macOS ones in Contents.
    for (const [plist, executableDir] of [['Info.plist', '.'], ['Contents/Info.plist', 'Contents/MacOS']]) {
        const plistPath = path.join(target, plist);
        if (!fs.existsSync(plistPath)) continue;

        const executable = await plistString(plistPath, 'CFBundleExecutable')
            ?? path.basename(target, path.extname(target));
        const binary = path.join(target, executableDir, executable);
        if (fs.existsSync(binary)) return binary;
    }

    throw new Error(`Could not find the main binary of ${path.basename(target)}`);
}
