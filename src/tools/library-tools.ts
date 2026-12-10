//
//  library-tools.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-11-30
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Language model tools that let chat agents list, add, unpack, and inspect
//  IPAs and APKs in the App Library.
//

import * as vscode from 'vscode';
import {
    LanguageModelTool, LanguageModelToolInvocationOptions, LanguageModelToolInvocationPrepareOptions,
    LanguageModelToolResult, LanguageModelTextPart, MarkdownString, PreparedToolInvocation,
} from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { Util } from '../util';
import { IPACommands } from '../commands/ipa-commands';
import { APKCommands } from '../commands/apk-commands';
import { LibraryProvider } from '../views/library-provider';
import { inspectorInfoSections, notifyAppUnpacked } from '../extension-api';
import { gatherAppInfo, renderAppInfoMarkdown } from '../commands/lib/app-info';
import { gatherApkInfo, renderApkInfoMarkdown, kUnpackedApkSuffix } from '../commands/lib/apk-info';
import {
    Platform, LibraryEntry, libraryLocation, libraryDestinationDir, libraryArchiveName, platformForPath,
    allLibraryEntries,
} from '../commands/lib/library';

// Helpers //

function textResult(value: string | object): LanguageModelToolResult {
    const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    return new LanguageModelToolResult([new LanguageModelTextPart(text)]);
}

function expandHome(p: string): string {
    return p.startsWith('~') ? path.join(os.homedir(), p.slice(1)) : p;
}

/** The library root, or an error the model can relay to the user. */
function requireLibraryRoot(): string {
    const root = libraryLocation();
    if (!root) {
        throw new Error('The App Library location is not configured. Ask the user to set the "tweakstudio.ipa.storageLocation" setting.');
    }
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
        throw new Error(`The App Library location does not exist or is not a directory: ${root}`);
    }
    return root;
}

function isArchive(fsPath: string): boolean {
    return /\.(ipa|apk)$/i.test(fsPath);
}

function unpackedPathFor(archivePath: string): string {
    return platformForPath(archivePath) === 'android'
        ? APKCommands.unpackedPathForAPK(archivePath)
        : IPACommands.appPathForIPA(archivePath);
}

/** The archive an unpacked directory came from, if it sits beside it. */
function archivePathFor(unpackedPath: string, platform: Platform): string | undefined {
    const [suffix, ext] = platform === 'android' ? [kUnpackedApkSuffix, '.apk'] : ['.app', '.ipa'];
    const candidate = path.join(path.dirname(unpackedPath), `${path.basename(unpackedPath, suffix)}${ext}`);
    return fs.existsSync(candidate) ? candidate : undefined;
}

/** Unpack beside the archive. Leaves an existing unpacked copy alone unless `overwrite`. */
async function unpackArchive(archivePath: string, overwrite: boolean): Promise<{ unpacked: string; alreadyUnpacked: boolean }> {
    const unpacked = unpackedPathFor(archivePath);
    if (fs.existsSync(unpacked)) {
        if (!overwrite) return { unpacked, alreadyUnpacked: true };
        fs.rmSync(unpacked, { recursive: true, force: true });
    }

    const platform = platformForPath(archivePath) ?? 'ios';
    if (platform === 'android') {
        await APKCommands.extractAPK(archivePath, unpacked);
    } else {
        await IPACommands.extractIPA(archivePath, unpacked);
    }
    await Util.removeQuarantine(unpacked);
    notifyAppUnpacked({ platform, path: unpacked, archivePath });
    return { unpacked, alreadyUnpacked: false };
}

/** Move a file, falling back to copy + delete across volumes. */
function moveFile(source: string, destination: string): void {
    try {
        fs.renameSync(source, destination);
    } catch (error: any) {
        if (error.code !== 'EXDEV') throw error;
        fs.copyFileSync(source, destination);
        fs.unlinkSync(source);
    }
}

function describeEntry(entry: LibraryEntry) {
    return {
        name: entry.base,
        platform: entry.platform,
        date: entry.date,
        archive: entry.archive,
        unpacked: entry.unpacked,
    };
}

// List //

interface ListInput {
    query?: string;
    platform?: Platform;
    limit?: number;
}

class ListLibraryAppsTool implements LanguageModelTool<ListInput> {
    async invoke(options: LanguageModelToolInvocationOptions<ListInput>): Promise<LanguageModelToolResult> {
        const { query, platform, limit = 50 } = options.input;
        const root = requireLibraryRoot();

        let entries = allLibraryEntries(root);
        if (platform) entries = entries.filter(e => e.platform === platform);
        if (query) {
            const words = query.toLowerCase().split(/\s+/).filter(Boolean);
            entries = entries.filter(e => {
                const haystack = `${e.base} ${e.date ?? ''}`.toLowerCase();
                return words.every(w => haystack.includes(w));
            });
        }

        return textResult({
            libraryLocation: root,
            total: entries.length,
            entries: entries.slice(0, Math.max(1, limit)).map(describeEntry),
        });
    }
}

// Add //

interface AddInput {
    paths: string[];
    unpack?: boolean;
    overwrite?: boolean;
}

class AddToLibraryTool implements LanguageModelTool<AddInput> {
    prepareInvocation(options: LanguageModelToolInvocationPrepareOptions<AddInput>): PreparedToolInvocation {
        const { paths, unpack, overwrite } = options.input;
        const list = paths.map(p => `- \`${p}\``).join('\n');
        const extras = [unpack && 'unpack them', overwrite && 'replace any existing copies'].filter(Boolean).join(' and ');

        return {
            invocationMessage: `Adding ${paths.length} archive(s) to the App Library`,
            confirmationMessages: {
                title: 'Move to App Library?',
                message: new MarkdownString(`Move these files into the App Library${extras ? `, then ${extras}` : ''}:\n\n${list}`),
            },
        };
    }

    async invoke(options: LanguageModelToolInvocationOptions<AddInput>): Promise<LanguageModelToolResult> {
        const { paths, unpack = false, overwrite = false } = options.input;
        const root = requireLibraryRoot();
        const organizeByDate = vscode.workspace.getConfiguration('tweakstudio.ipa').get<boolean>('organizeByDate') ?? true;
        const destinationDir = libraryDestinationDir(root, organizeByDate);
        fs.mkdirSync(destinationDir, { recursive: true });

        const results: object[] = [];
        for (const input of paths) {
            const source = path.resolve(expandHome(input));
            try {
                if (!isArchive(source)) throw new Error('Not an .ipa or .apk file');
                if (!fs.existsSync(source) || !fs.statSync(source).isFile()) throw new Error('File does not exist');

                const archive = path.join(destinationDir, libraryArchiveName(source));
                if (archive !== source) {
                    if (fs.existsSync(archive) && !overwrite) {
                        throw new Error(`Already in the library at ${archive}. Pass overwrite: true to replace it.`);
                    }
                    moveFile(source, archive);
                }

                const result: Record<string, unknown> = { source, archive };
                if (unpack) Object.assign(result, await unpackArchive(archive, overwrite));
                results.push(result);
            } catch (error: any) {
                results.push({ source, error: error.message });
            }
        }

        LibraryProvider.shared?.refresh();
        return textResult({ libraryLocation: root, results });
    }
}

// Unpack //

interface UnpackInput {
    archivePath: string;
    overwrite?: boolean;
}

class UnpackLibraryAppTool implements LanguageModelTool<UnpackInput> {
    prepareInvocation(options: LanguageModelToolInvocationPrepareOptions<UnpackInput>): PreparedToolInvocation {
        const { archivePath, overwrite } = options.input;
        const name = path.basename(archivePath);
        const prepared: PreparedToolInvocation = { invocationMessage: `Unpacking ${name}` };

        const unpacked = unpackedPathFor(path.resolve(expandHome(archivePath)));
        if (overwrite && fs.existsSync(unpacked)) {
            prepared.confirmationMessages = {
                title: 'Replace unpacked app?',
                message: `Delete and re-extract ${path.basename(unpacked)} from ${name}?`,
            };
        }
        return prepared;
    }

    async invoke(options: LanguageModelToolInvocationOptions<UnpackInput>): Promise<LanguageModelToolResult> {
        const { archivePath, overwrite = false } = options.input;
        const archive = path.resolve(expandHome(archivePath));
        if (!isArchive(archive)) throw new Error(`Not an .ipa or .apk file: ${archive}`);
        if (!fs.existsSync(archive)) throw new Error(`File does not exist: ${archive}`);

        const result = await unpackArchive(archive, overwrite);
        LibraryProvider.shared?.refresh();
        return textResult({ archive, ...result });
    }
}

// Info //

interface InfoInput {
    path: string;
}

class GetLibraryAppInfoTool implements LanguageModelTool<InfoInput> {
    prepareInvocation(options: LanguageModelToolInvocationPrepareOptions<InfoInput>): PreparedToolInvocation {
        return { invocationMessage: `Gathering info for ${path.basename(options.input.path)}` };
    }

    async invoke(options: LanguageModelToolInvocationOptions<InfoInput>): Promise<LanguageModelToolResult> {
        const target = path.resolve(expandHome(options.input.path));
        const platform = platformForPath(target);
        if (!platform) throw new Error(`Not an .ipa, .apk, .app, or ${kUnpackedApkSuffix} path: ${target}`);

        const archive = isArchive(target) ? target : archivePathFor(target, platform);
        const unpacked = isArchive(target) ? unpackedPathFor(target) : target;
        if (!fs.existsSync(unpacked)) {
            throw new Error(`${path.basename(target)} has not been unpacked yet. Unpack it with tweakstudio_unpackLibraryApp first.`);
        }

        // The icon is a large base64 data URI that's useless to the model.
        let markdown: string;
        if (platform === 'android') {
            const info = await gatherApkInfo(unpacked, archive);
            const sections = await inspectorInfoSections({ platform, path: unpacked, archivePath: archive });
            markdown = renderApkInfoMarkdown({ ...info, iconDataUri: undefined }, sections);
        } else {
            const info = await gatherAppInfo(unpacked);
            const sections = await inspectorInfoSections({
                platform, path: unpacked, archivePath: archive, mainBinaryPath: info.mainBinaryPath,
            });
            markdown = renderAppInfoMarkdown({ ...info, iconDataUri: undefined }, sections);
        }

        const header = [`Unpacked: ${unpacked}`, archive && `Archive: ${archive}`].filter(Boolean).join('\n');
        return textResult(`${header}\nRelative links below are relative to the unpacked path.\n\n${markdown}`);
    }
}

/** Register the App Library chat tools. Names must match `languageModelTools` in package.json. */
export function registerLibraryTools(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
        vscode.lm.registerTool('tweakstudio_listLibraryApps', new ListLibraryAppsTool()),
        vscode.lm.registerTool('tweakstudio_addToLibrary', new AddToLibraryTool()),
        vscode.lm.registerTool('tweakstudio_unpackLibraryApp', new UnpackLibraryAppTool()),
        vscode.lm.registerTool('tweakstudio_getLibraryAppInfo', new GetLibraryAppInfoTool()),
    );
}
