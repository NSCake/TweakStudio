//
//  res-chunks.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Builders for the binary chunk formats shared by compiled XML and the
//  resource table, so tests can construct inputs without an APK fixture.
//

export const CHUNK_STRING_POOL = 0x0001;

/** Round up to the next multiple of four, as chunk sizes must be aligned. */
export function pad4(n: number): number {
    return (4 - (n % 4)) % 4;
}

/**
 * Build a RES_STRING_POOL chunk. Strings are kept short enough that both
 * length prefixes fit in a single byte.
 */
export function buildStringPool(strings: string[], utf8: boolean): Buffer {
    const encoded: Buffer[] = strings.map(s => {
        if (utf8) {
            const bytes = Buffer.from(s, 'utf8');
            // UTF-16 length, byte length, data, NUL.
            return Buffer.concat([Buffer.from([s.length, bytes.length]), bytes, Buffer.from([0])]);
        }
        const bytes = Buffer.from(s, 'utf16le');
        const header = Buffer.alloc(2);
        header.writeUInt16LE(s.length, 0);
        return Buffer.concat([header, bytes, Buffer.from([0, 0])]);
    });

    const offsets = Buffer.alloc(strings.length * 4);
    let running = 0;
    encoded.forEach((buf, i) => {
        offsets.writeUInt32LE(running, i * 4);
        running += buf.length;
    });

    const data = Buffer.concat(encoded);
    const padding = Buffer.alloc(pad4(data.length));
    const headerSize = 28;
    const stringsStart = headerSize + offsets.length;
    const size = stringsStart + data.length + padding.length;

    const header = Buffer.alloc(headerSize);
    header.writeUInt16LE(CHUNK_STRING_POOL, 0);
    header.writeUInt16LE(headerSize, 2);
    header.writeUInt32LE(size, 4);
    header.writeUInt32LE(strings.length, 8);
    header.writeUInt32LE(0, 12);                       // styleCount
    header.writeUInt32LE(utf8 ? 1 << 8 : 0, 16);       // flags
    header.writeUInt32LE(stringsStart, 20);
    header.writeUInt32LE(0, 24);                       // stylesStart

    return Buffer.concat([header, offsets, data, padding]);
}
