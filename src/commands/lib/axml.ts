//
//  axml.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  A self-contained decoder for Android's binary XML ("AXML") format, which is
//  how AndroidManifest.xml and compiled res/*.xml are stored inside an APK.
//  Implemented in-process so APK support works without apktool/aapt installed.
//

/** Res_value data types we care about (frameworks/base ResourceTypes.h). */
export const enum ResType {
    NULL = 0x00,
    REFERENCE = 0x01,
    ATTRIBUTE = 0x02,
    STRING = 0x03,
    FLOAT = 0x04,
    DIMENSION = 0x05,
    FRACTION = 0x06,
    INT_DEC = 0x10,
    INT_HEX = 0x11,
    INT_BOOLEAN = 0x12,
    INT_COLOR_ARGB8 = 0x1c,
    INT_COLOR_RGB8 = 0x1d,
    INT_COLOR_ARGB4 = 0x1e,
    INT_COLOR_RGB4 = 0x1f,
}

export const ANDROID_NS = 'http://schemas.android.com/apk/res/android';

/** A single decoded attribute on an element. */
export interface AxmlAttribute {
    /** Resolved namespace URI, if the attribute is namespaced. */
    namespace?: string;
    name: string;
    /** Display value: the raw string when present, else the formatted typed value. */
    value: string;
    type: number;
    /** The raw 32-bit payload — a resource ID when `type` is REFERENCE. */
    data: number;
}

/** A decoded element. */
export interface AxmlNode {
    name: string;
    attributes: AxmlAttribute[];
    children: AxmlNode[];
}

export interface AxmlDocument {
    root: AxmlNode;
    /** prefix → uri, as declared in the document. */
    namespaces: Map<string, string>;
}

// Chunk types //

const CHUNK_STRING_POOL = 0x0001;
const CHUNK_XML_START_NAMESPACE = 0x0100;
const CHUNK_XML_END_NAMESPACE = 0x0101;
const CHUNK_XML_START_ELEMENT = 0x0102;
const CHUNK_XML_END_ELEMENT = 0x0103;
const CHUNK_XML_CDATA = 0x0104;
const CHUNK_XML_RESOURCE_MAP = 0x0180;

const UTF8_FLAG = 1 << 8;

/**
 * Well-known `android:` attribute resource IDs. Some obfuscators blank the
 * attribute names in the string pool, leaving only the resource map to
 * identify them; this table recovers the names we actually read.
 */
const ANDROID_ATTR_NAMES: Record<number, string> = {
    0x01010000: 'theme',
    0x01010001: 'label',
    0x01010002: 'icon',
    0x01010003: 'name',
    0x01010006: 'permission',
    0x01010007: 'readPermission',
    0x01010008: 'writePermission',
    0x01010009: 'protectionLevel',
    0x0101000b: 'sharedUserId',
    0x0101000c: 'hasCode',
    0x0101000e: 'enabled',
    0x0101000f: 'debuggable',
    0x01010010: 'exported',
    0x01010011: 'process',
    0x01010018: 'authorities',
    0x01010020: 'description',
    0x01010024: 'value',
    0x01010025: 'resource',
    0x01010026: 'mimeType',
    0x01010027: 'scheme',
    0x01010028: 'host',
    0x01010029: 'port',
    0x0101002a: 'path',
    0x0101002b: 'pathPattern',
    0x0101002c: 'pathPrefix',
    0x0101020c: 'minSdkVersion',
    0x0101021b: 'versionCode',
    0x0101021c: 'versionName',
    0x01010270: 'targetSdkVersion',
    0x01010271: 'maxSdkVersion',
    0x01010280: 'allowBackup',
    0x0101028e: 'required',
    0x010104ea: 'extractNativeLibs',
    0x010104ec: 'usesCleartextTraffic',
    0x01010527: 'networkSecurityConfig',
};

/** Read a length-prefixed string out of a string pool. Returns '' on any overrun. */
function readPoolString(buf: Buffer, pos: number, utf8: boolean): string {
    try {
        if (utf8) {
            // Two length prefixes — the UTF-16 length, then the byte length.
            // Each is one byte, or two when the high bit of the first is set.
            let p = pos;
            p += (buf.readUInt8(p) & 0x80) ? 2 : 1;

            const first = buf.readUInt8(p);
            let byteLength: number;
            if (first & 0x80) {
                byteLength = ((first & 0x7f) << 8) | buf.readUInt8(p + 1);
                p += 2;
            } else {
                byteLength = first;
                p += 1;
            }

            return buf.toString('utf8', p, p + byteLength);
        }

        let p = pos;
        let length = buf.readUInt16LE(p);
        p += 2;
        if (length & 0x8000) {
            length = ((length & 0x7fff) << 16) | buf.readUInt16LE(p);
            p += 2;
        }
        return buf.toString('utf16le', p, p + length * 2);
    } catch {
        return '';
    }
}

/** Decode a RES_STRING_POOL chunk starting at `start`. */
export function parseStringPool(buf: Buffer, start: number): string[] {
    const headerSize = buf.readUInt16LE(start + 2);
    const stringCount = buf.readUInt32LE(start + 8);
    const flags = buf.readUInt32LE(start + 16);
    const stringsStart = buf.readUInt32LE(start + 20);
    const utf8 = (flags & UTF8_FLAG) !== 0;

    const strings: string[] = [];
    for (let i = 0; i < stringCount; i++) {
        const offsetPos = start + headerSize + i * 4;
        if (offsetPos + 4 > buf.length) break;
        const offset = buf.readUInt32LE(offsetPos);
        strings.push(readPoolString(buf, start + stringsStart + offset, utf8));
    }
    return strings;
}

/** Format a Res_value as the string a human would see in source XML. */
export function formatResValue(type: number, data: number, strings: string[]): string {
    switch (type) {
        case ResType.NULL: return '';
        case ResType.STRING: return strings[data] ?? '';
        case ResType.REFERENCE: return `@0x${(data >>> 0).toString(16).padStart(8, '0')}`;
        case ResType.ATTRIBUTE: return `?0x${(data >>> 0).toString(16).padStart(8, '0')}`;
        case ResType.INT_BOOLEAN: return data !== 0 ? 'true' : 'false';
        case ResType.INT_HEX: return `0x${(data >>> 0).toString(16)}`;
        case ResType.INT_DEC: return String(data | 0);
        case ResType.FLOAT: {
            const b = Buffer.alloc(4);
            b.writeUInt32LE(data >>> 0, 0);
            return String(b.readFloatLE(0));
        }
        case ResType.DIMENSION: return formatComplex(data, ['px', 'dip', 'sp', 'pt', 'in', 'mm'], 1);
        case ResType.FRACTION: return formatComplex(data, ['%', '%p'], 100);
        case ResType.INT_COLOR_ARGB8:
        case ResType.INT_COLOR_RGB8:
        case ResType.INT_COLOR_ARGB4:
        case ResType.INT_COLOR_RGB4:
            return `#${(data >>> 0).toString(16).padStart(8, '0')}`;
        default: return String(data | 0);
    }
}

/** Decode a TYPE_DIMENSION/TYPE_FRACTION complex value into "12.5dip" form. */
function formatComplex(data: number, units: string[], scale: number): string {
    // Mantissa is the top 24 bits, scaled by a radix picked from bits 4-5.
    const MANTISSA_MULT = 1 / (1 << 8);
    const RADIX_MULTS = [
        MANTISSA_MULT,
        MANTISSA_MULT / (1 << 7),
        MANTISSA_MULT / (1 << 15),
        MANTISSA_MULT / (1 << 23),
    ];

    const mantissa = (data & 0xffffff00) | 0; // keep the sign
    const radix = (data >> 4) & 0x3;
    const unit = data & 0xf;

    const value = mantissa * RADIX_MULTS[radix] * scale;
    return `${Math.round(value * 100) / 100}${units[unit] ?? ''}`;
}

/**
 * Decode a binary XML document. Returns undefined if the buffer isn't AXML
 * (e.g. it's already plaintext XML, which callers can use as-is).
 */
export function parseAxml(buf: Buffer): AxmlDocument | undefined {
    if (buf.length < 8) return undefined;
    const fileType = buf.readUInt16LE(0);
    // 0x0003 is RES_XML_TYPE; anything else isn't a compiled XML document.
    if (fileType !== 0x0003) return undefined;

    const fileSize = Math.min(buf.readUInt32LE(4), buf.length);
    let strings: string[] = [];
    let resourceMap: number[] = [];
    const namespaces = new Map<string, string>();
    const uriByPrefix = new Map<string, string>();

    const stack: AxmlNode[] = [];
    let root: AxmlNode | undefined;

    let offset = buf.readUInt16LE(2); // past the file header
    while (offset + 8 <= fileSize) {
        const type = buf.readUInt16LE(offset);
        const headerSize = buf.readUInt16LE(offset + 2);
        const size = buf.readUInt32LE(offset + 4);
        if (size < 8 || offset + size > fileSize) break;

        switch (type) {
            case CHUNK_STRING_POOL:
                strings = parseStringPool(buf, offset);
                break;

            case CHUNK_XML_RESOURCE_MAP: {
                const count = (size - headerSize) / 4;
                resourceMap = [];
                for (let i = 0; i < count; i++) {
                    resourceMap.push(buf.readUInt32LE(offset + headerSize + i * 4));
                }
                break;
            }

            case CHUNK_XML_START_NAMESPACE: {
                const prefix = strings[buf.readInt32LE(offset + 16)] ?? '';
                const uri = strings[buf.readInt32LE(offset + 20)] ?? '';
                if (uri) {
                    namespaces.set(prefix, uri);
                    uriByPrefix.set(uri, prefix);
                }
                break;
            }

            case CHUNK_XML_START_ELEMENT: {
                const node = parseStartElement(buf, offset, headerSize, strings, resourceMap);
                if (stack.length) stack[stack.length - 1].children.push(node);
                else if (!root) root = node;
                stack.push(node);
                break;
            }

            case CHUNK_XML_END_ELEMENT:
                stack.pop();
                break;

            case CHUNK_XML_END_NAMESPACE:
            case CHUNK_XML_CDATA:
            default:
                break;
        }

        offset += size;
    }

    return root ? { root, namespaces } : undefined;
}

function parseStartElement(
    buf: Buffer, offset: number, headerSize: number, strings: string[], resourceMap: number[],
): AxmlNode {
    const nameIndex = buf.readInt32LE(offset + 20);
    const attributeStart = buf.readUInt16LE(offset + 24);
    const attributeSize = buf.readUInt16LE(offset + 26) || 20;
    const attributeCount = buf.readUInt16LE(offset + 28);

    const node: AxmlNode = {
        name: strings[nameIndex] ?? '',
        attributes: [],
        children: [],
    };

    let attr = offset + headerSize + attributeStart;
    for (let i = 0; i < attributeCount; i++, attr += attributeSize) {
        if (attr + 20 > buf.length) break;

        const nsIndex = buf.readInt32LE(attr);
        const attrNameIndex = buf.readInt32LE(attr + 4);
        const rawValueIndex = buf.readInt32LE(attr + 8);
        const type = buf.readUInt8(attr + 15);
        const data = buf.readUInt32LE(attr + 16);

        // Prefer the pooled name; fall back to the resource map when a
        // protector has blanked the attribute names.
        let name = strings[attrNameIndex] ?? '';
        if (!name) {
            const resId = resourceMap[attrNameIndex];
            name = (resId !== undefined ? ANDROID_ATTR_NAMES[resId] : undefined) ?? `attr_0x${(resId ?? 0).toString(16)}`;
        }

        const raw = rawValueIndex >= 0 ? strings[rawValueIndex] : undefined;
        node.attributes.push({
            namespace: nsIndex >= 0 ? strings[nsIndex] : undefined,
            name,
            value: raw ?? formatResValue(type, data, strings),
            type,
            data,
        });
    }

    return node;
}

// Querying //

/** The value of `name` in the android namespace (falling back to any namespace). */
export function attr(node: AxmlNode, name: string): string | undefined {
    return findAttr(node, name)?.value;
}

export function findAttr(node: AxmlNode, name: string): AxmlAttribute | undefined {
    return node.attributes.find(a => a.name === name && a.namespace === ANDROID_NS)
        ?? node.attributes.find(a => a.name === name);
}

/** Interpret an attribute as a boolean, if it is present and unambiguous. */
export function boolAttr(node: AxmlNode, name: string): boolean | undefined {
    const value = attr(node, name);
    if (value === undefined) return undefined;
    if (value === 'true' || value === '1') return true;
    if (value === 'false' || value === '0') return false;
    return undefined;
}

/** Direct children with the given tag name. */
export function children(node: AxmlNode, name: string): AxmlNode[] {
    return node.children.filter(c => c.name === name);
}

/** Depth-first walk over every element in the tree, root included. */
export function walk(node: AxmlNode, visit: (node: AxmlNode) => void): void {
    visit(node);
    for (const child of node.children) walk(child, visit);
}

// Serialization //

function escapeXml(text: string): string {
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

/** Re-emit a decoded document as readable, indented XML. */
export function axmlToString(doc: AxmlDocument): string {
    const prefixes = new Map<string, string>();
    for (const [prefix, uri] of doc.namespaces) prefixes.set(uri, prefix);

    const lines: string[] = ['<?xml version="1.0" encoding="utf-8"?>'];

    const emit = (node: AxmlNode, depth: number) => {
        const pad = '    '.repeat(depth);
        const parts: string[] = [];

        // Namespace declarations belong on the root element.
        if (depth === 0) {
            for (const [prefix, uri] of doc.namespaces) {
                parts.push(`xmlns:${prefix}="${escapeXml(uri)}"`);
            }
        }

        for (const a of node.attributes) {
            const prefix = a.namespace ? prefixes.get(a.namespace) : undefined;
            const qualified = prefix ? `${prefix}:${a.name}` : a.name;
            parts.push(`${qualified}="${escapeXml(a.value)}"`);
        }

        // One attribute per line once an element carries more than one.
        const open = parts.length > 1
            ? `${pad}<${node.name}\n${parts.map(p => `${pad}    ${p}`).join('\n')}`
            : `${pad}<${node.name}${parts.length ? ` ${parts[0]}` : ''}`;

        if (node.children.length === 0) {
            lines.push(`${open} />`);
            return;
        }

        lines.push(`${open}>`);
        for (const child of node.children) emit(child, depth + 1);
        lines.push(`${pad}</${node.name}>`);
    };

    emit(doc.root, 0);
    lines.push('');
    return lines.join('\n');
}
