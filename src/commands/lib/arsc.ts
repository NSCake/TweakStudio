//
//  arsc.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  A minimal reader for an APK's compiled resource table (resources.arsc).
//  Only enough of the format is implemented to turn the resource references
//  found in AndroidManifest.xml — the app label and icon, mainly — into real
//  strings and file paths.
//

import { parseStringPool, ResType } from './axml';

/** One value of a resource, for one device configuration. */
export interface ResolvedResource {
    type: number;
    data: number;
    /** Screen density of the config this value came from (0 = any). */
    density: number;
    /** Locale of the config this value came from; absent means any locale. */
    locale?: string;
    /** The pooled string, when `type` is STRING. */
    string?: string;
}

const CHUNK_STRING_POOL = 0x0001;
const CHUNK_TABLE = 0x0002;
const CHUNK_TABLE_PACKAGE = 0x0200;
const CHUNK_TABLE_TYPE = 0x0201;

const ENTRY_FLAG_COMPLEX = 0x0001;
const ENTRY_FLAG_COMPACT = 0x0008;

const TYPE_FLAG_SPARSE = 0x01;
const TYPE_FLAG_OFFSET16 = 0x02;

const NO_ENTRY = 0xffffffff;

/**
 * A parsed resource table. Resource IDs are `0xPPTTEEEE` — package, type,
 * entry — and each ID can carry many values, one per device configuration.
 */
export class ResourceTable {
    /** resource ID → every configuration's value for it. */
    private readonly values = new Map<number, ResolvedResource[]>();

    /**
     * Locale qualifiers the table carries configurations for. A compiled APK
     * has no res/values-xx folders — the localizations only show up here.
     */
    readonly locales = new Set<string>();

    constructor(private readonly globalStrings: string[]) {}

    add(resId: number, value: ResolvedResource): void {
        const list = this.values.get(resId);
        if (list) list.push(value);
        else this.values.set(resId, [value]);
    }

    /** Every value recorded for a resource ID. */
    all(resId: number): ResolvedResource[] {
        return this.values.get(resId) ?? [];
    }

    /**
     * Resolve a resource to a string, following one level of reference
     * indirection. Prefers the default configuration, so a localized app
     * reports its base label rather than whichever translation came first.
     */
    resolveString(resId: number, depth = 0): string | undefined {
        const candidates = this.all(resId);
        if (candidates.length === 0 || depth > 4) return undefined;

        const preferred = candidates.find(c => !c.locale && c.density === 0)
            ?? candidates.find(c => !c.locale)
            ?? candidates[0];
        if (preferred.type === ResType.STRING) return preferred.string;
        if (preferred.type === ResType.REFERENCE && preferred.data !== resId) {
            return this.resolveString(preferred.data, depth + 1);
        }
        return undefined;
    }

    /**
     * Resolve a resource that points at a packaged file (an icon, say),
     * returning the highest-density variant's path relative to the APK root.
     */
    resolveFile(resId: number, depth = 0): string | undefined {
        const candidates = this.all(resId);
        if (candidates.length === 0 || depth > 4) return undefined;

        const files = candidates.filter(c => c.type === ResType.STRING && c.string);
        if (files.length > 0) {
            files.sort((a, b) => b.density - a.density);
            return files[0].string;
        }

        // Not a file itself — follow the densest reference we have.
        const refs = candidates.filter(c => c.type === ResType.REFERENCE && c.data !== resId);
        if (refs.length === 0) return undefined;
        refs.sort((a, b) => b.density - a.density);
        return this.resolveFile(refs[0].data, depth + 1);
    }

    get stringCount(): number {
        return this.globalStrings.length;
    }
}

/** Parse resources.arsc. Returns undefined if the buffer isn't a resource table. */
export function parseArsc(buf: Buffer): ResourceTable | undefined {
    if (buf.length < 12 || buf.readUInt16LE(0) !== CHUNK_TABLE) return undefined;

    const headerSize = buf.readUInt16LE(2);
    const fileSize = Math.min(buf.readUInt32LE(4), buf.length);

    let globalStrings: string[] = [];
    let table: ResourceTable | undefined;

    let offset = headerSize;
    while (offset + 8 <= fileSize) {
        const type = buf.readUInt16LE(offset);
        const size = buf.readUInt32LE(offset + 4);
        if (size < 8 || offset + size > fileSize) break;

        if (type === CHUNK_STRING_POOL && !table) {
            globalStrings = parseStringPool(buf, offset);
            table = new ResourceTable(globalStrings);
        } else if (type === CHUNK_TABLE_PACKAGE && table) {
            parsePackage(buf, offset, size, globalStrings, table);
        }

        offset += size;
    }

    return table;
}

function parsePackage(
    buf: Buffer, start: number, size: number, globalStrings: string[], table: ResourceTable,
): void {
    const headerSize = buf.readUInt16LE(start + 2);
    const packageId = buf.readUInt32LE(start + 8);

    // A package id of 0 means a dynamic (shared library) package; the manifest
    // references we resolve always live in the app's own package.
    const effectiveId = packageId === 0 ? 0x7f : packageId;

    let offset = start + headerSize;
    const end = start + size;
    while (offset + 8 <= end) {
        const type = buf.readUInt16LE(offset);
        const chunkSize = buf.readUInt32LE(offset + 4);
        if (chunkSize < 8 || offset + chunkSize > end) break;

        if (type === CHUNK_TABLE_TYPE) {
            parseType(buf, offset, chunkSize, effectiveId, globalStrings, table);
        }

        offset += chunkSize;
    }
}

function parseType(
    buf: Buffer, start: number, size: number, packageId: number,
    globalStrings: string[], table: ResourceTable,
): void {
    const headerSize = buf.readUInt16LE(start + 2);
    const typeId = buf.readUInt8(start + 8);
    const flags = buf.readUInt8(start + 9);
    const entryCount = buf.readUInt32LE(start + 12);
    const entriesStart = buf.readUInt32LE(start + 16);

    // ResTable_config begins at +20: size u32, mcc/mnc, then the locale at
    // config+8, and the screen density as a u16 at config+14.
    const config = start + 20;
    const configSize = buf.readUInt32LE(config);
    const density = configSize >= 16 ? buf.readUInt16LE(config + 14) : 0;

    const locale = configSize >= 12 ? readConfigLocale(buf, config) : undefined;
    if (locale) table.locales.add(locale);

    const sparse = (flags & TYPE_FLAG_SPARSE) !== 0;
    const offset16 = (flags & TYPE_FLAG_OFFSET16) !== 0;
    const indexStart = start + headerSize;
    const dataStart = start + entriesStart;

    // Guard against absurd counts from a malformed/truncated table.
    if (entryCount > 0x10000 || dataStart > start + size) return;

    for (let i = 0; i < entryCount; i++) {
        let entryIndex = i;
        let entryOffset: number;

        if (sparse) {
            const pos = indexStart + i * 4;
            if (pos + 4 > buf.length) break;
            entryIndex = buf.readUInt16LE(pos);
            entryOffset = buf.readUInt16LE(pos + 2) * 4;
        } else if (offset16) {
            const pos = indexStart + i * 2;
            if (pos + 2 > buf.length) break;
            const raw = buf.readUInt16LE(pos);
            if (raw === 0xffff) continue;
            entryOffset = raw * 4;
        } else {
            const pos = indexStart + i * 4;
            if (pos + 4 > buf.length) break;
            entryOffset = buf.readUInt32LE(pos);
            if (entryOffset === NO_ENTRY) continue;
        }

        const entry = dataStart + entryOffset;
        if (entry + 8 > buf.length) continue;

        const value = readEntryValue(buf, entry, globalStrings, density, locale);
        if (!value) continue;

        const resId = ((packageId & 0xff) << 24) | ((typeId & 0xff) << 16) | (entryIndex & 0xffff);
        table.add(resId >>> 0, value);
    }
}

/**
 * Decode the language/country out of a ResTable_config, as "fr" or "pt-rBR".
 * Returns undefined for the default (language-agnostic) configuration.
 *
 * Two-letter codes are stored as plain ASCII. Three-letter codes are packed
 * into the same two bytes with the high bit set, five bits per letter, offset
 * from 'a'.
 */
function readConfigLocale(buf: Buffer, config: number): string | undefined {
    // Letters count up from 'a'; numeric regions (e.g. "419") count from '0'.
    const unpack = (b0: number, b1: number, base: number): string | undefined => {
        if (b0 === 0) return undefined;
        if ((b0 & 0x80) === 0) return String.fromCharCode(b0, b1);

        return String.fromCharCode(
            base + (b1 & 0x1f),
            base + ((b1 & 0xe0) >> 5) + ((b0 & 0x03) << 3),
            base + ((b0 & 0x7c) >> 2),
        );
    };

    const language = unpack(buf.readUInt8(config + 8), buf.readUInt8(config + 9), 0x61 /* 'a' */);
    if (!language) return undefined;

    const country = unpack(buf.readUInt8(config + 10), buf.readUInt8(config + 11), 0x30 /* '0' */);
    return country ? `${language}-r${country}` : language;
}

/** Read one ResTable_entry's simple value. Complex (bag) entries are skipped. */
function readEntryValue(
    buf: Buffer, entry: number, globalStrings: string[], density: number, locale?: string,
): ResolvedResource | undefined {
    const word0 = buf.readUInt16LE(entry);
    const flags = buf.readUInt16LE(entry + 2);

    let type: number;
    let data: number;

    if (flags & ENTRY_FLAG_COMPACT) {
        // Compact entries pack the value inline: the key takes the size slot
        // and the value's data type rides in the high byte of the flags.
        type = (flags >> 8) & 0xff;
        data = buf.readUInt32LE(entry + 4);
    } else if (flags & ENTRY_FLAG_COMPLEX) {
        return undefined; // A bag (style/array); not something we resolve.
    } else {
        const entryHeaderSize = word0 || 8;
        const valueOffset = entry + entryHeaderSize;
        if (valueOffset + 8 > buf.length) return undefined;
        type = buf.readUInt8(valueOffset + 3);
        data = buf.readUInt32LE(valueOffset + 4);
    }

    return {
        type,
        data: data >>> 0,
        density,
        locale,
        string: type === ResType.STRING ? globalStrings[data] : undefined,
    };
}
