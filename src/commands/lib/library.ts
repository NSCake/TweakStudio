//
//  library.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-11-30
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  On-disk layout of the App Library, shared by the library view, the add
//  command, and the chat tools.
//

import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { kUnpackedApkSuffix } from './apk-info';

export const kMonths = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** Which mobile platform an entry in the library belongs to. */
export type Platform = 'ios' | 'android';

/** The archive extension and unpacked-directory suffix for each platform. */
export const kLibraryPlatforms: { platform: Platform; archiveExt: string; unpackedExt: string; label: string }[] = [
    { platform: 'ios', archiveExt: '.ipa', unpackedExt: '.app', label: 'IPA' },
    { platform: 'android', archiveExt: '.apk', unpackedExt: kUnpackedApkSuffix, label: 'APK' },
];

/** An archive and/or its unpacked form, paired by platform and base name. */
export interface LibraryEntry {
    platform: Platform;
    /** 'IPA' or 'APK'. */
    label: string;
    base: string;
    archive?: string;
    unpacked?: string;
    /** The `<year>/<Mon Day>` folder holding the entry, when filed by date. */
    date?: string;
}

/** The configured library root with `~` expanded, or undefined if unset. */
export function libraryLocation(): string | undefined {
    let location = vscode.workspace.getConfiguration('tweakstudio.ipa').get<string>('storageLocation');
    if (!location) return undefined;
    if (location.startsWith('~')) location = path.join(os.homedir(), location.slice(1));
    return location;
}

/** The folder new archives are filed into: the root, or `<root>/<year>/<Mon Day>`. */
export function libraryDestinationDir(root: string, organizeByDate: boolean, now = new Date()): string {
    if (!organizeByDate) return root;
    return path.join(root, now.getFullYear().toString(), `${kMonths[now.getMonth()]} ${now.getDate()}`);
}

/** The filename an archive gets in the library, minus server-added noise. */
export function libraryArchiveName(sourcePath: string): string {
    return path.basename(sourcePath)
        .replace(/-repack/g, '') // Strip '-repack' to avoid confusion in library
        .replace(/-[^.]+$/, ''); // Strip server suffix (from last hyphen to file extension)
}

/** The platform of an archive or unpacked directory, judged by its extension. */
export function platformForPath(fsPath: string): Platform | undefined {
    const lower = fsPath.toLowerCase().replace(/\/+$/, '');
    return kLibraryPlatforms.find(p => lower.endsWith(p.archiveExt) || lower.endsWith(p.unpackedExt))?.platform;
}

/** The entries directly inside `dir`, sorted by name. */
export function libraryEntriesIn(dir: string): LibraryEntry[] {
    let dirents: fs.Dirent[];
    try {
        dirents = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
        return [];
    }

    // Keyed by platform and base name so an IPA and an APK of the same app stay separate.
    const entries = new Map<string, LibraryEntry>();
    const bucket = (platform: Platform, label: string, base: string) => {
        const key = `${platform}:${base}`;
        let entry = entries.get(key);
        if (!entry) { entry = { platform, label, base }; entries.set(key, entry); }
        return entry;
    };

    for (const dirent of dirents) {
        const name = dirent.name.toLowerCase();
        for (const { platform, archiveExt, unpackedExt, label } of kLibraryPlatforms) {
            if (dirent.isFile() && name.endsWith(archiveExt)) {
                const base = dirent.name.slice(0, -archiveExt.length);
                bucket(platform, label, base).archive = path.join(dir, dirent.name);
            } else if (dirent.isDirectory() && name.endsWith(unpackedExt)) {
                const base = dirent.name.slice(0, -unpackedExt.length);
                bucket(platform, label, base).unpacked = path.join(dir, dirent.name);
            }
        }
    }

    return [...entries.values()]
        .sort((a, b) => a.base.localeCompare(b.base) || a.label.localeCompare(b.label));
}

/** Every entry in the library, newest day first, then any filed at the root. */
export function allLibraryEntries(root: string): LibraryEntry[] {
    const dayKey = (day: string) => {
        const [month, date] = day.split(' ');
        return kMonths.indexOf(month) * 100 + (Number(date) || 0);
    };

    const results: LibraryEntry[] = [];
    const years = subdirs(root).filter(name => /^\d{4}$/.test(name)).sort((a, b) => Number(b) - Number(a));
    for (const year of years) {
        const days = subdirs(path.join(root, year))
            .filter(name => kMonths.includes(name.split(' ')[0]))
            .sort((a, b) => dayKey(b) - dayKey(a));
        for (const day of days) {
            const date = `${year}/${day}`;
            results.push(...libraryEntriesIn(path.join(root, year, day)).map(e => ({ ...e, date })));
        }
    }

    results.push(...libraryEntriesIn(root));
    return results;
}

export function subdirs(dir: string): string[] {
    try {
        return fs.readdirSync(dir, { withFileTypes: true })
            .filter(e => e.isDirectory())
            .map(e => e.name);
    } catch {
        return [];
    }
}
