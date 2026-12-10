//
//  arsc.test.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Exercises the resources.arsc reader against hand-built tables.
//

import * as assert from 'assert';
import { parseArsc } from '../src/commands/lib/arsc';
import { buildStringPool } from './helpers/res-chunks';

const CHUNK_TABLE = 0x0002;
const CHUNK_TABLE_PACKAGE = 0x0200;
const CHUNK_TABLE_TYPE = 0x0201;

const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;

const PACKAGE_HEADER_SIZE = 288;

interface ConfigOptions {
    /** Two-character language code, e.g. 'fr'. */
    language?: string;
    /** Two-character region, e.g. 'BR'. */
    region?: string;
    /** Packed three-character region, e.g. '419'. */
    packedRegion?: string;
    density?: number;
}

/** Pack a three-character code the way ResTable_config does. */
function packCode(code: string, base: number): [number, number] {
    const a = code.charCodeAt(0) - base;
    const b = code.charCodeAt(1) - base;
    const c = code.charCodeAt(2) - base;
    // b0 = 0x80 | (c << 2) | (b >> 3); b1 = (b << 5) | a
    const b0 = 0x80 | ((c & 0x1f) << 2) | ((b >> 3) & 0x03);
    const b1 = ((b & 0x07) << 5) | (a & 0x1f);
    return [b0, b1];
}

/** A ResTable_config: size, mcc/mnc, locale, then screen type. */
function buildConfig(options: ConfigOptions): Buffer {
    const size = 28;
    const config = Buffer.alloc(size);
    config.writeUInt32LE(size, 0);

    if (options.language) {
        config.writeUInt8(options.language.charCodeAt(0), 8);
        config.writeUInt8(options.language.charCodeAt(1), 9);
    }
    if (options.region) {
        config.writeUInt8(options.region.charCodeAt(0), 10);
        config.writeUInt8(options.region.charCodeAt(1), 11);
    }
    if (options.packedRegion) {
        const [b0, b1] = packCode(options.packedRegion, 0x30 /* '0' */);
        config.writeUInt8(b0, 10);
        config.writeUInt8(b1, 11);
    }

    config.writeUInt16LE(options.density ?? 0, 14);
    return config;
}

interface EntryValue { entryIndex: number; type: number; data: number }

/** A RES_TABLE_TYPE chunk holding simple (non-bag) entries. */
function buildTypeChunk(typeId: number, config: ConfigOptions, entries: EntryValue[]): Buffer {
    const configBuf = buildConfig(config);
    const headerSize = 20 + configBuf.length;

    // Entries are indexed densely from 0; absent ones get the no-entry marker.
    const maxIndex = Math.max(...entries.map(e => e.entryIndex));
    const entryCount = maxIndex + 1;

    const offsets = Buffer.alloc(entryCount * 4, 0xff); // 0xffffffff = no entry
    const entryBufs: Buffer[] = [];
    let running = 0;

    for (const entry of entries) {
        offsets.writeUInt32LE(running, entry.entryIndex * 4);

        // ResTable_entry (8 bytes) followed by a Res_value (8 bytes).
        const buf = Buffer.alloc(16);
        buf.writeUInt16LE(8, 0);          // entry header size
        buf.writeUInt16LE(0, 2);          // flags: simple value
        buf.writeUInt32LE(0, 4);          // key index
        buf.writeUInt16LE(8, 8);          // value size
        buf.writeUInt8(0, 10);            // res0
        buf.writeUInt8(entry.type, 11);
        buf.writeUInt32LE(entry.data, 12);

        entryBufs.push(buf);
        running += buf.length;
    }

    const entryData = Buffer.concat(entryBufs);
    const entriesStart = headerSize + offsets.length;
    const size = entriesStart + entryData.length;

    const header = Buffer.alloc(20);
    header.writeUInt16LE(CHUNK_TABLE_TYPE, 0);
    header.writeUInt16LE(headerSize, 2);
    header.writeUInt32LE(size, 4);
    header.writeUInt8(typeId, 8);
    header.writeUInt8(0, 9);              // flags
    header.writeUInt16LE(0, 10);          // reserved
    header.writeUInt32LE(entryCount, 12);
    header.writeUInt32LE(entriesStart, 16);

    return Buffer.concat([header, configBuf, offsets, entryData]);
}

function buildPackage(packageId: number, typeChunks: Buffer[]): Buffer {
    const body = Buffer.concat(typeChunks);
    const header = Buffer.alloc(PACKAGE_HEADER_SIZE);
    header.writeUInt16LE(CHUNK_TABLE_PACKAGE, 0);
    header.writeUInt16LE(PACKAGE_HEADER_SIZE, 2);
    header.writeUInt32LE(PACKAGE_HEADER_SIZE + body.length, 4);
    header.writeUInt32LE(packageId, 8);
    // name[128] stays zeroed; typeStrings/keyStrings offsets are unused here.
    return Buffer.concat([header, body]);
}

function buildTable(strings: string[], packages: Buffer[]): Buffer {
    const pool = buildStringPool(strings, true);
    const body = Buffer.concat([pool, ...packages]);

    const header = Buffer.alloc(12);
    header.writeUInt16LE(CHUNK_TABLE, 0);
    header.writeUInt16LE(12, 2);
    header.writeUInt32LE(12 + body.length, 4);
    header.writeUInt32LE(packages.length, 8);

    return Buffer.concat([header, body]);
}

suite('ARSC Parser Tests', () => {

    test('Rejects buffers that are not resource tables', () => {
        assert.strictEqual(parseArsc(Buffer.alloc(0)), undefined);
        assert.strictEqual(parseArsc(Buffer.from('not a resource table', 'utf8')), undefined);
    });

    test('Resolves a string resource by ID', () => {
        const table = parseArsc(buildTable(
            ['Speedometer', 'Other'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x07, {}, [{ entryIndex: 0x46, type: TYPE_STRING, data: 0 }]),
            ])],
        ));

        assert.ok(table);
        assert.strictEqual(table!.resolveString(0x7f070046), 'Speedometer');
        assert.strictEqual(table!.resolveString(0x7f070099), undefined);
    });

    test('Follows one reference to the string behind it', () => {
        const table = parseArsc(buildTable(
            ['Real Label'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x07, {}, [
                    { entryIndex: 0, type: TYPE_REFERENCE, data: 0x7f070001 },
                    { entryIndex: 1, type: TYPE_STRING, data: 0 },
                ]),
            ])],
        ))!;

        assert.strictEqual(table.resolveString(0x7f070000), 'Real Label');
    });

    test('Does not loop on a self-referencing resource', () => {
        const table = parseArsc(buildTable(
            ['unused'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x07, {}, [{ entryIndex: 0, type: TYPE_REFERENCE, data: 0x7f070000 }]),
            ])],
        ))!;

        assert.strictEqual(table.resolveString(0x7f070000), undefined);
    });

    test('Picks the highest-density file for an icon', () => {
        const table = parseArsc(buildTable(
            ['res/mipmap-mdpi/ic.png', 'res/mipmap-xxxhdpi/ic.png', 'res/mipmap-hdpi/ic.png'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x0d, { density: 160 }, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
                buildTypeChunk(0x0d, { density: 640 }, [{ entryIndex: 0, type: TYPE_STRING, data: 1 }]),
                buildTypeChunk(0x0d, { density: 240 }, [{ entryIndex: 0, type: TYPE_STRING, data: 2 }]),
            ])],
        ))!;

        assert.strictEqual(table.resolveFile(0x7f0d0000), 'res/mipmap-xxxhdpi/ic.png');
    });

    test('Prefers the default configuration when resolving strings', () => {
        const table = parseArsc(buildTable(
            ['Bonjour', 'Hello'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x07, { language: 'fr' }, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
                buildTypeChunk(0x07, {}, [{ entryIndex: 0, type: TYPE_STRING, data: 1 }]),
            ])],
        ))!;

        assert.strictEqual(table.resolveString(0x7f070000), 'Hello');
    });

    test('Collects locales, including packed numeric regions', () => {
        const table = parseArsc(buildTable(
            ['x'],
            [buildPackage(0x7f, [
                buildTypeChunk(0x07, {}, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
                buildTypeChunk(0x07, { language: 'fr' }, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
                buildTypeChunk(0x07, { language: 'pt', region: 'BR' }, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
                buildTypeChunk(0x07, { language: 'es', packedRegion: '419' }, [{ entryIndex: 0, type: TYPE_STRING, data: 0 }]),
            ])],
        ))!;

        const locales = [...table.locales].sort();
        assert.deepStrictEqual(locales, ['es-r419', 'fr', 'pt-rBR']);
    });

    test('Reads resources from a non-default package ID', () => {
        const table = parseArsc(buildTable(
            ['From another package'],
            [buildPackage(0x02, [
                buildTypeChunk(0x01, {}, [{ entryIndex: 5, type: TYPE_STRING, data: 0 }]),
            ])],
        ))!;

        assert.strictEqual(table.resolveString(0x02010005), 'From another package');
    });
});
