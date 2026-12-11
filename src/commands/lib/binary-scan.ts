//
//  binary-scan.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Locating executable code inside an unpacked app, on either platform.
//

import * as path from 'path';
import * as fs from 'fs';

/** True if `dirPath` looks like a directory an APK was unpacked into (`Foo.unpacked`). */
export function isUnpackedApk(dirPath: string): boolean {
    return dirPath.toLowerCase().replace(/\/+$/, '').endsWith('.unpacked');
}

/** Read the first `count` bytes of a file. Returns undefined if unreadable. */
function readMagic(filePath: string, count: number): Buffer | undefined {
    try {
        const buf = Buffer.alloc(count);
        const fd = fs.openSync(filePath, 'r');
        const bytesRead = fs.readSync(fd, buf, 0, count, 0);
        fs.closeSync(fd);
        return bytesRead < count ? undefined : buf;
    } catch {
        return undefined;
    }
}

/** Mach-O or universal-binary magic, in either endianness. */
export function isMachO(filePath: string): boolean {
    const buf = readMagic(filePath, 4);
    if (!buf) return false;

    const magic = buf.readUInt32BE(0);
    return magic === 0xcefaedfe // MH_MAGIC 32-bit LE
        || magic === 0xfeedface // MH_CIGAM 32-bit BE
        || magic === 0xcffaedfe // MH_MAGIC_64 LE
        || magic === 0xfeedfacf // MH_CIGAM_64 BE
        || magic === 0xcafebabe // FAT_MAGIC
        || magic === 0xbebafeca; // FAT_CIGAM
}

/** ELF magic — Android's native libraries and executables. */
export function isELF(filePath: string): boolean {
    const buf = readMagic(filePath, 4);
    return !!buf && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
}

/** Dalvik executable magic ("dex\n035\0" and friends). */
export function isDex(filePath: string): boolean {
    const buf = readMagic(filePath, 4);
    return !!buf && buf.toString('latin1', 0, 4) === 'dex\n';
}

/** Recursively collect files matching a predicate, skipping unreadable dirs. */
export function findFiles(dir: string, matches: (filePath: string) => boolean): string[] {
    const results: string[] = [];

    const walk = (currentDir: string) => {
        try {
            for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
                const fullPath = path.join(currentDir, entry.name);
                if (entry.isDirectory()) {
                    walk(fullPath);
                } else if (entry.isFile() && matches(fullPath)) {
                    results.push(fullPath);
                }
            }
        } catch { /* skip inaccessible dirs */ }
    };

    walk(dir);
    return results;
}

/** Every Mach-O image inside a .app bundle. */
export function findMachOFiles(dir: string): string[] {
    return findFiles(dir, isMachO);
}

/**
 * Every file worth running `strings` over in an unpacked APK: the native
 * libraries and the DEX bytecode, which is where an Android app's strings live.
 */
export function findAndroidBinaries(dir: string): string[] {
    return findFiles(dir, file => isELF(file) || isDex(file));
}
