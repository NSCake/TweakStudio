//
//  util.ts
//  Tweak Studio
//  
//  Created by Tanner Bennett on 2021-06-27
//  Copyright © 2021 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import * as fs from 'fs';
import path from 'path';
import { QuickPick, QuickPickItem, QuickPickOptions, Uri, window, workspace } from 'vscode';
import TweakStudioWorkspace from './workspace';
import { exec, execSync } from 'child_process';
import { randomUUID } from 'crypto';

type QuickPickOptionsPro = QuickPickOptions & {
    mustPickSome?: boolean;
    title?: string;
};

type QuickPickOneOptions = Omit<QuickPickOptionsPro, 'canPickMany'>;
type QuickPickManyOptions = QuickPickOptionsPro & { canPickMany: true };

export type MessageItemT<T extends String> = vscode.MessageItem & {
    title: T;
}

/** `getAfter` is the default behavior when neither `getAt` or `getAfter` are supplied */
type SplitGetOptions<T> = {
    /** The index of the resulting split to return */
    getAt?: number;
    /** Whether to return everything after the first split component as one string */
    getAfter?: true;
    /** The value to use when getAt is out of bounds, or when `split()` returns a single-element array */
    defaultValue: T;
}

export class Util {
    
    /** Mostly just for debugging */
    static sleep(ms: number): Promise<void> {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
    
    static isObject(value: unknown): value is Record<string, unknown> {
        return !!value && typeof value === 'object' && !Array.isArray(value);
    }
    
    static isString(value: unknown): value is string {
        return typeof value === 'string';
    }

    /** Converts a string to an array split by the given string */
    static arrayOrSplitBy(value: string | string[], splitBy: string): string[] {
        if (Array.isArray(value)) {
            return value;
        }

        return value.split(splitBy).map(s => s.trim());
    }

    /** Remove the last component of a string split by splitby */
    static popLast(str: string, splitby: string): string {
        if (!str.includes(splitby)) { return str; }

        const components = str.split(splitby);
        components.pop();
        return components.join(splitby);
    }
    
    /**
     * Safely split a string and get the value at the desired index,
     * or return a default value when the desired index is out-of-bounds.
     */
    static splitAndGet<T>(str: string, splitBy: string, options: SplitGetOptions<T>): string | T {
        const parts = str.split(splitBy);

        // We want a specific index
        if (options.getAt) {
            const at = options.getAt;
            return parts.length > at ? parts[at] : options.defaultValue;
        }

        // There is 0 or 1 components, use default value
        if (parts.length < 2) {
            return options.defaultValue;
        }

        // We want everything after the first split component
        return parts.slice(1).join(splitBy);
    }

    /**
     * @param onlyFirst whether to return the first element of value
     * @return The value or a rejected promise
     */
    static valueOrReject<T>(value: T | undefined): T | Promise<T> {
        if (value) {
            return value;
        }
        
        return Promise.reject();
    }
    
    /** Returns the first element of an array, or rejects if array is empty or undefined */
    static firstOrReject<T>(value: T[] | undefined): T | Promise<T> {
        if (value && value.length > 0) {
            return value[0];
        }

        return Promise.reject();
    }

    /**
     * Returns a list of architecture strings (in slice order) or rejects if not a Mach-O.
     * One architecture means it is not a FAT binary.
     */
    static async archsForFile(path: string): Promise<string[]> {
        await this.assertBinaryNotEncrypted(path);
        
        return new Promise((resolve, reject) => {
            exec(`lipo -archs '${path}'`, (error, stdout, stderr) => {
                if (error) {
                    // Attempt to extract the lipo error message directly, first
                    const msg = error.message.split('lipo: ')[1].replace('\n', '');
                    error.message = msg ?? error.message;
                    reject(error);
                } else {
                    resolve(stdout.replace('\n', '').split(' '));
                }
            });
        });
    }
    
    /** Make sure this binary isn't fairplay encrpyted, using otool */
    static assertBinaryNotEncrypted(path: string): Promise<void> {
        return new Promise((resolve, reject) => {
            // We use `cat` to hide grep failing if no match found, while
            // allowing errors from `otool` missing or something
            exec(`otool -l '${path}' | grep cryptid | cat`, (error, stdout, stderr) => {
                if (error) {
                    reject(error);
                } else if (stdout.includes('cryptid 1')) {
                    reject({ message: 'Binary is FairPlay encrypted' });
                } else {
                    resolve();
                }
            });
        });
    }
    
    /** Get the Xcode developer directory with xcode-select */
    static getDeveloperDirectory(): Promise<string> {
        return new Promise((resolve, reject) => {
            exec(`xcode-select -p`, (error, stdout, stderr) => {
                if (error) {
                    reject(error);
                } else {
                    resolve(stdout.replace('\n', ''));
                }
            });
        });
    }
    
    /** Create a QuickPick with the given choices and options */
    static createQuickPick<T extends QuickPickItem>(choices: T[], options?: QuickPickOptions): QuickPick<T> {
        const quickPick = window.createQuickPick<T>();
        quickPick.items = choices;
        if (options?.placeHolder) {
            quickPick.placeholder = options.placeHolder;
        }
        if (options?.canPickMany) {
            quickPick.canSelectMany = options.canPickMany;
        }
        return quickPick;
    }

    /** Returns one choice, rejects if nothing selected */
    static pickFrom<T extends QuickPickItem>(choices: T[], options?: QuickPickOneOptions): Promise<T> {
        return new Promise((resolve, reject) => {
            const quickPick = this.createQuickPick(choices, options);
            quickPick.title = options?.title;

            quickPick.onDidChangeSelection((selection: readonly QuickPickItem[]) => {
                if (selection.length) {
                    // @ts-ignore
                    resolve(selection[0]);
                } else {
                    reject();
                }

                quickPick.hide();
            });
            
            quickPick.onDidHide(() => quickPick.dispose());
            quickPick.show();
        });
    }
    
    /** Returns one choice, rejects if nothing selected */
    static async pickString(choices: string[], options?: QuickPickOneOptions): Promise<string> {
        const choice = await window.showQuickPick(choices, options);
        return this.valueOrReject(choice);
    }
    
    /** Returns one or more choices, rejects if nothing selected */
    static async pickStrings(choices: string[], options?: QuickPickManyOptions): Promise<string[]> {
        const chosen = await window.showQuickPick(choices, { ...options, canPickMany: true });
        return this.valueOrReject(chosen);
    }

    /** Returns one folder selection, rejects if nothing selected */
    static async selectSingleFolder(): Promise<Uri> {
        const selection = await window.showOpenDialog({
            canSelectMany: false,
            canSelectFiles: false,
            canSelectFolders: true,
        });

        return this.firstOrReject(selection);
    }
    
    /** Select a single file to open, rejects if nothing selected */
    static async selectSingleFile(startIn?: Uri | string): Promise<Uri> {
        const selection = await window.showOpenDialog({
            canSelectMany: false,
            canSelectFiles: true,
            canSelectFolders: false, // .app counts as file
            defaultUri: this.isString(startIn) ? Uri.file(startIn) : startIn,
        });

        let path = await this.firstOrReject(selection);
        // Try again if a .app folder was selected to allow selecting inside app
        if (path.fsPath.endsWith('.app')) {
            return this.selectSingleFile(path);
        }
        
        return path;
    }
    
    /**
     * Returns the folder path for the given setting or rejects and prompts
     * the user to populate the setting with an info message. If the user presses
     * the button, the open dialog will allow them to select a folder.
     */
    static async getOrPromptForPathSetting(setting: string, prompt: string, action: string): Promise<string> {
        // Workspace API breaks the preference key into two parts, see below
        const components = setting.split('.');
        const key = components.pop();
        setting = components.join('.');

        if (!key) {
            return Promise.reject();
        }

        let value: string | undefined = workspace.getConfiguration(setting).get(key);
        if (value && value !== '') {
            return value;
        }
        
        const choice = await window.showWarningMessage(prompt, action);
        if (choice) {
            value = (await this.selectSingleFolder()).fsPath;
            workspace.getConfiguration(setting).update(key, value);
            return value;
        }
        
        return Promise.reject();
    }

    /** Parse the .github/CODEOWNERS file and return all nonempty, non-comment lines */
    static async codeowners(): Promise<string[]> {
        const cwd = TweakStudioWorkspace.workspaceRootOrThrows();
        const codeownersAbsolutePath = path.join(cwd, '.github/CODEOWNERS');

        try {
            // Get the lines of the CODEOWNERS file from the current working directory
            const codeownersFile = await workspace.fs.readFile(Uri.file(codeownersAbsolutePath));
            const lines = codeownersFile.toString().split('\n').map(s => s.trim());

            // Ignore comments and empty lines
            const validLines = lines.filter(line => {
                return !line.startsWith('#') && line.includes('/');
            });

            return validLines;
        } catch (error) {
            // Return empty array if CODEOWNERS doesn't exist
            return [];
        }
    }

    /** Convert a codeowner handle to a display name - stub for customization */
    static displayNameFromCodeowner(codeownerHandle: string): string {
        // Remove common prefixes
        codeownerHandle = codeownerHandle.replace(/^@[^/]+\//, '');
        // Convert dashes/underscores to spaces and title case
        return codeownerHandle.split(/[-_]/).map(word =>
            word.charAt(0).toUpperCase() + word.slice(1).toLowerCase()
        ).join(' ');
    }

    /**
     * Given the lines of a CODEOWNERS file, return a list of codeowners for `relativePathOrError`.
     * `relativePathOrError` can even be a full error message as long as it starts with a relative file path.
     */
    static codeownersForFile(codeownerLines: string[], relativePathOrError: string): string[] {
        if (!relativePathOrError.includes('/')) {
            throw new Error('Input does not contain a path');
        }

        // Add a leading / if it's missing
        if (!relativePathOrError.startsWith('/')) {
            relativePathOrError = '/' + relativePathOrError;
        }

        // Find the line(s) whose path this file is under
        const matches = codeownerLines.filter(line => {
            const components = line.split(' ');
            const path = components[0];
            return relativePathOrError.startsWith(path);
        });

        // Pull the list of codeowners out of each matching line and flatten them
        const codeowners = matches.map(line => line.split(' ').slice(1));
        return Array.from(new Set(codeowners.flat())).sort();
    }

    /** Get a URI for a file in the workspace root */
    static workspaceFileURI(relativePath: string): Uri {
        const workspaceRoot = workspace.workspaceFolders?.[0].uri;
        if (!workspaceRoot) {
            throw new Error('No workspace folder open');
        }
        return Uri.joinPath(workspaceRoot, relativePath);
    }

    /** Read a file as a string */
    static async readFile(uri: Uri | string): Promise<string> {
        const fileUri = typeof uri === 'string' ? Uri.file(uri) : uri;
        const data = await workspace.fs.readFile(fileUri);
        return data.toString();
    }

    /** Create or replace a file with the given content */
    static async createOrReplaceFile(uri: Uri | string, content: string, open: boolean = false): Promise<void> {
        const fileUri = typeof uri === 'string' ? Uri.file(uri) : uri;
        await workspace.fs.writeFile(fileUri, Buffer.from(content, 'utf8'));

        if (open) {
            await window.showTextDocument(fileUri);
        }
    }

    /** Choose a file and read its contents */
    static async chooseAndReadFile(prompt: string): Promise<string> {
        const uri = await this.selectSingleFile();
        return this.readFile(uri);
    }

    /** Create a date string in YYYY-MM-DD or YYYY-MM-DD-HHmmss format */
    static dateString(includeTime: boolean = false): string {
        const now = new Date();
        const year = now.getFullYear();
        const month = String(now.getMonth() + 1).padStart(2, '0');
        const day = String(now.getDate()).padStart(2, '0');

        if (!includeTime) {
            return `${year}-${month}-${day}`;
        }

        const hours = String(now.getHours()).padStart(2, '0');
        const minutes = String(now.getMinutes()).padStart(2, '0');
        const seconds = String(now.getSeconds()).padStart(2, '0');
        return `${year}-${month}-${day}-${hours}${minutes}${seconds}`;
    }

    /** Create message items with a close affordance */
    static messageItemsWithCloseAffordance(items: string[]): any[] {
        return items.map((item, index) => ({
            title: item,
            isCloseAffordance: index === items.length - 1
        }));
    }

    /** Given some text, parse out any substrings matching a `/path/to/file:line:column` like pattern */
    static filesFromLineOrSelection(lineOrSelection: string): string[] {
        let lines = [lineOrSelection];
        // Split into lines if needed
        if (lineOrSelection.includes('\n')) {
            lines = lineOrSelection.split('\n');
        }

        return lines
            // Remove non-file lines
            .filter(line => line.includes('/'))
            // Convert lines to files
            .map(line => {

                // Pull file out of line with regex
                const match = line.match(/(?:\/?[\w.\-\+]+)+(?:\.[\w.\-\+]+)?(?::\d+)?(?::\d+)?/);
                if (!match) { return null; }
                // Remove leading / if present, unless the path is absolute
                const file = match[0].startsWith('/') && !path.isAbsolute(match[0])
                    ? match[0].slice(1)
                    : match[0];

                return file;
            })
            // Remove files that failed to parse
            .filter(file => file !== null) as string[];
    }

    /** Given some text, parse out the first substring matching a `//path/to/target:TargetName` like pattern */
    static targetIDFromLineOrSelection(lineOrSelection: string): string | undefined {
        // Split into lines if needed
        if (lineOrSelection.includes('\n')) {
            lineOrSelection = lineOrSelection.split('\n')[0];
        }

        const match = lineOrSelection.match(/\/\/([^:\s]+):([^:\s]+)/)?.[0];
        if (!match) {
            return undefined;
        }

        return match;
    }

    static tempFile(file: string): string {
        // Call mkdir -p /var/tmp/tweakstudio first
        execSync('mkdir -p /var/tmp/tweakstudio');
        const prefixUUID = randomUUID().split('-')[0];
        return path.join('/var/tmp/tweakstudio', `${prefixUUID}-${file}`);
    }

    /** Execute a shell command with the given arguments */
    static async shell(command: string, args: string[]): Promise<void> {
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

    /**
     * Unified file picker that can offer the active editor, a clipboard path,
     * and/or a file-picker dialog as sources. All sources are filtered by extension.
     *
     * At least one source must be enabled. If only one candidate is found and
     * filePicker is false, that candidate is returned directly without showing a QuickPick.
     */
    static async chooseFile(options?: {
        /** Lowercase extensions without the dot, e.g. ['txt', 'md']. Omit to allow any. */
        extensions?: string[];
        /** Offer the active text editor's file as an option. Default false. */
        allowActiveEditor?: boolean;
        /** Offer a file path found on the clipboard as an option. Default false. */
        allowClipboard?: boolean;
        /** Include a "Browse…" file-picker option. Default true. */
        filePicker?: boolean;
        /** Title shown on the QuickPick. */
        title?: string;
    }): Promise<Uri | undefined> {
        const exts = options?.extensions;
        const allowPicker = options?.filePicker !== false;

        const matchesExt = (filePath: string) => {
            if (!exts || exts.length === 0) return true;
            const ext = path.extname(filePath).replace(/^\./, '').toLowerCase();
            return exts.includes(ext);
        };

        type Candidate = { label: string; detail: string; uri: Uri };
        const candidates: Candidate[] = [];

        if (options?.allowActiveEditor) {
            const editorUri = window.activeTextEditor?.document.uri;
            if (editorUri && editorUri.scheme === 'file' && matchesExt(editorUri.fsPath)) {
                candidates.push({
                    label: `$(file) ${path.basename(editorUri.fsPath)}`,
                    detail: editorUri.fsPath,
                    uri: editorUri,
                });
            }
        }

        if (options?.allowClipboard) {
            const clip = (await vscode.env.clipboard.readText()).trim();
            if (clip && fs.existsSync(clip) && matchesExt(clip)) {
                candidates.push({
                    label: `$(clippy) ${path.basename(clip)}`,
                    detail: clip,
                    uri: Uri.file(clip),
                });
            }
        }

        // If there's exactly one candidate and no picker, return it directly
        if (candidates.length === 1 && !allowPicker) {
            return candidates[0].uri;
        }

        // If there are no candidates and no picker, nothing to offer
        if (candidates.length === 0 && !allowPicker) {
            return undefined;
        }

        // If there are no candidates, skip the QuickPick and go straight to the picker
        if (candidates.length === 0) {
            return Util.showFilePicker(exts, options?.title);
        }

        const browseItem = { label: '$(folder-opened) Browse…', detail: '', uri: undefined as unknown as Uri };
        const items = allowPicker ? [...candidates, browseItem] : candidates;

        const choice = await window.showQuickPick(items, {
            title: options?.title,
            placeHolder: 'Choose a file',
        });

        if (!choice) return undefined;
        if (choice === browseItem) return Util.showFilePicker(exts, options?.title);
        return choice.uri;
    }

    private static async showFilePicker(extensions?: string[], title?: string): Promise<Uri | undefined> {
        const filters: Record<string, string[]> = {};
        if (extensions && extensions.length > 0) {
            filters['Files'] = extensions;
        } else {
            filters['All Files'] = ['*'];
        }
        const result = await window.showOpenDialog({
            canSelectFiles: true,
            canSelectFolders: false,
            canSelectMany: false,
            filters,
            title,
        });
        return result?.[0];
    }

    /** Remove macOS quarantine attribute from a file or directory */
    static async removeQuarantine(path: string): Promise<void> {
        try {
            await this.shell('xattr', ['-dr', 'com.apple.quarantine', path]);
        } catch (error: any) {
            // Silently ignore errors - the file may not have quarantine attributes
            // or xattr command may fail for other non-critical reasons
        }
    }
}
