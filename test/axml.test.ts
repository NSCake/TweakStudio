//
//  axml.test.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  Exercises the binary AndroidManifest.xml decoder against hand-built chunks,
//  so the format handling is pinned down without shipping an APK fixture.
//

import * as assert from 'assert';
import {
    parseAxml, axmlToString, attr, findAttr, boolAttr, children, walk, ANDROID_NS,
} from '../src/commands/lib/axml';
import { buildStringPool } from './helpers/res-chunks';

// Chunk builders //

const CHUNK_START_NAMESPACE = 0x0100;
const CHUNK_END_NAMESPACE = 0x0101;
const CHUNK_START_ELEMENT = 0x0102;
const CHUNK_END_ELEMENT = 0x0103;
const CHUNK_RESOURCE_MAP = 0x0180;

function buildResourceMap(ids: number[]): Buffer {
    const size = 8 + ids.length * 4;
    const buf = Buffer.alloc(size);
    buf.writeUInt16LE(CHUNK_RESOURCE_MAP, 0);
    buf.writeUInt16LE(8, 2);
    buf.writeUInt32LE(size, 4);
    ids.forEach((id, i) => buf.writeUInt32LE(id, 8 + i * 4));
    return buf;
}

/** START_NAMESPACE / END_NAMESPACE share a layout. */
function buildNamespace(type: number, prefix: number, uri: number): Buffer {
    const buf = Buffer.alloc(24);
    buf.writeUInt16LE(type, 0);
    buf.writeUInt16LE(16, 2);
    buf.writeUInt32LE(24, 4);
    buf.writeUInt32LE(0, 8);            // lineNumber
    buf.writeInt32LE(-1, 12);           // comment
    buf.writeInt32LE(prefix, 16);
    buf.writeInt32LE(uri, 20);
    return buf;
}

interface TestAttr { ns: number; name: number; rawValue: number; type: number; data: number }

function buildStartElement(name: number, attrs: TestAttr[]): Buffer {
    const size = 16 + 20 + attrs.length * 20;
    const buf = Buffer.alloc(size);
    buf.writeUInt16LE(CHUNK_START_ELEMENT, 0);
    buf.writeUInt16LE(16, 2);
    buf.writeUInt32LE(size, 4);
    buf.writeUInt32LE(0, 8);            // lineNumber
    buf.writeInt32LE(-1, 12);           // comment
    buf.writeInt32LE(-1, 16);           // ns
    buf.writeInt32LE(name, 20);
    buf.writeUInt16LE(20, 24);          // attributeStart, from the extended header
    buf.writeUInt16LE(20, 26);          // attributeSize
    buf.writeUInt16LE(attrs.length, 28);
    buf.writeUInt16LE(0, 30);           // idIndex
    buf.writeUInt16LE(0, 32);           // classIndex
    buf.writeUInt16LE(0, 34);           // styleIndex

    attrs.forEach((a, i) => {
        const at = 36 + i * 20;
        buf.writeInt32LE(a.ns, at);
        buf.writeInt32LE(a.name, at + 4);
        buf.writeInt32LE(a.rawValue, at + 8);
        buf.writeUInt16LE(8, at + 12);  // value size
        buf.writeUInt8(0, at + 14);     // res0
        buf.writeUInt8(a.type, at + 15);
        buf.writeUInt32LE(a.data, at + 16);
    });

    return buf;
}

function buildEndElement(name: number): Buffer {
    const buf = Buffer.alloc(24);
    buf.writeUInt16LE(CHUNK_END_ELEMENT, 0);
    buf.writeUInt16LE(16, 2);
    buf.writeUInt32LE(24, 4);
    buf.writeUInt32LE(0, 8);
    buf.writeInt32LE(-1, 12);
    buf.writeInt32LE(-1, 16);           // ns
    buf.writeInt32LE(name, 20);
    return buf;
}

/** Wrap chunks in the RES_XML file header. */
function buildDocument(chunks: Buffer[]): Buffer {
    const body = Buffer.concat(chunks);
    const header = Buffer.alloc(8);
    header.writeUInt16LE(0x0003, 0);
    header.writeUInt16LE(8, 2);
    header.writeUInt32LE(8 + body.length, 4);
    return Buffer.concat([header, body]);
}

const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_BOOLEAN = 0x12;

/**
 * A small but realistic manifest:
 *
 *   <manifest xmlns:android="…" package="com.example.app" versionCode="42">
 *       <application android:label="Example" android:debuggable="true" />
 *   </manifest>
 */
function buildSampleManifest(utf8 = true): Buffer {
    const strings = [
        'android',          // 0 - ns prefix
        ANDROID_NS,         // 1 - ns uri
        'manifest',         // 2
        'application',      // 3
        'package',          // 4
        'versionCode',      // 5
        'label',            // 6
        'debuggable',       // 7
        'com.example.app',  // 8
        'Example',          // 9
    ];

    return buildDocument([
        buildStringPool(strings, utf8),
        buildNamespace(CHUNK_START_NAMESPACE, 0, 1),
        buildStartElement(2, [
            { ns: -1, name: 4, rawValue: 8, type: TYPE_STRING, data: 8 },
            { ns: -1, name: 5, rawValue: -1, type: TYPE_INT_DEC, data: 42 },
        ]),
        buildStartElement(3, [
            { ns: 1, name: 6, rawValue: 9, type: TYPE_STRING, data: 9 },
            { ns: 1, name: 7, rawValue: -1, type: TYPE_INT_BOOLEAN, data: 0xffffffff },
        ]),
        buildEndElement(3),
        buildEndElement(2),
        buildNamespace(CHUNK_END_NAMESPACE, 0, 1),
    ]);
}

suite('AXML Parser Tests', () => {

    test('Rejects buffers that are not compiled XML', () => {
        assert.strictEqual(parseAxml(Buffer.from('<?xml version="1.0"?><manifest/>', 'utf8')), undefined);
        assert.strictEqual(parseAxml(Buffer.alloc(0)), undefined);
        assert.strictEqual(parseAxml(Buffer.from([1, 2, 3, 4])), undefined);
    });

    test('Parses element tree and namespaces', () => {
        const doc = parseAxml(buildSampleManifest());
        assert.ok(doc, 'expected the document to parse');

        assert.strictEqual(doc!.root.name, 'manifest');
        assert.strictEqual(doc!.root.children.length, 1);
        assert.strictEqual(doc!.root.children[0].name, 'application');
        assert.strictEqual(doc!.namespaces.get('android'), ANDROID_NS);
    });

    test('Reads attributes of each typed value', () => {
        const doc = parseAxml(buildSampleManifest())!;
        const app = children(doc.root, 'application')[0];

        assert.strictEqual(attr(doc.root, 'package'), 'com.example.app');
        assert.strictEqual(attr(doc.root, 'versionCode'), '42');
        assert.strictEqual(attr(app, 'label'), 'Example');
        // 0xffffffff is how aapt encodes a boolean true.
        assert.strictEqual(boolAttr(app, 'debuggable'), true);
        assert.strictEqual(boolAttr(app, 'allowBackup'), undefined);
    });

    test('Parses UTF-16 string pools', () => {
        const doc = parseAxml(buildSampleManifest(false));
        assert.ok(doc);
        assert.strictEqual(doc!.root.name, 'manifest');
        assert.strictEqual(attr(doc!.root, 'package'), 'com.example.app');
    });

    test('Prefers the android-namespaced attribute', () => {
        // Same attribute name in two namespaces; the android one must win.
        const strings = ['android', ANDROID_NS, 'manifest', 'name', 'other', 'android-value', 'other-value'];
        const buf = buildDocument([
            buildStringPool(strings, true),
            buildNamespace(CHUNK_START_NAMESPACE, 0, 1),
            buildStartElement(2, [
                { ns: 4, name: 3, rawValue: 6, type: TYPE_STRING, data: 6 },
                { ns: 1, name: 3, rawValue: 5, type: TYPE_STRING, data: 5 },
            ]),
            buildEndElement(2),
        ]);

        const doc = parseAxml(buf)!;
        assert.strictEqual(attr(doc.root, 'name'), 'android-value');
        assert.strictEqual(findAttr(doc.root, 'name')!.namespace, ANDROID_NS);
    });

    test('Recovers blanked attribute names from the resource map', () => {
        // Obfuscators sometimes empty the attribute names, leaving only the
        // resource map to identify them. 0x01010003 is android:name.
        const strings = ['android', ANDROID_NS, 'manifest', '', 'com.example.Thing'];
        const buf = buildDocument([
            buildStringPool(strings, true),
            buildResourceMap([0, 0, 0, 0x01010003]),
            buildNamespace(CHUNK_START_NAMESPACE, 0, 1),
            buildStartElement(2, [
                { ns: 1, name: 3, rawValue: 4, type: TYPE_STRING, data: 4 },
            ]),
            buildEndElement(2),
        ]);

        const doc = parseAxml(buf)!;
        assert.strictEqual(attr(doc.root, 'name'), 'com.example.Thing');
    });

    test('Formats unresolved references as resource IDs', () => {
        const strings = ['android', ANDROID_NS, 'manifest', 'label'];
        const buf = buildDocument([
            buildStringPool(strings, true),
            buildNamespace(CHUNK_START_NAMESPACE, 0, 1),
            buildStartElement(2, [
                { ns: 1, name: 3, rawValue: -1, type: TYPE_REFERENCE, data: 0x7f070046 },
            ]),
            buildEndElement(2),
        ]);

        const doc = parseAxml(buf)!;
        const label = findAttr(doc.root, 'label')!;
        assert.strictEqual(label.value, '@0x7f070046');
        assert.strictEqual(label.type, TYPE_REFERENCE);
        // Callers resolve the ID against resources.arsc, so it must survive.
        assert.strictEqual(label.data, 0x7f070046);
    });

    test('Walks every element in the tree', () => {
        const doc = parseAxml(buildSampleManifest())!;
        const names: string[] = [];
        walk(doc.root, node => names.push(node.name));
        assert.deepStrictEqual(names, ['manifest', 'application']);
    });

    test('Serializes back to readable XML', () => {
        const doc = parseAxml(buildSampleManifest())!;
        const xml = axmlToString(doc);

        assert.ok(xml.startsWith('<?xml version="1.0" encoding="utf-8"?>'));
        assert.ok(xml.includes(`xmlns:android="${ANDROID_NS}"`));
        assert.ok(xml.includes('package="com.example.app"'));
        assert.ok(xml.includes('android:label="Example"'));
        assert.ok(xml.includes('</manifest>'));
    });

    test('Escapes markup in serialized attribute values', () => {
        const strings = ['android', ANDROID_NS, 'manifest', 'label', 'a & b <c> "d"'];
        const buf = buildDocument([
            buildStringPool(strings, true),
            buildNamespace(CHUNK_START_NAMESPACE, 0, 1),
            buildStartElement(2, [
                { ns: 1, name: 3, rawValue: 4, type: TYPE_STRING, data: 4 },
            ]),
            buildEndElement(2),
        ]);

        const xml = axmlToString(parseAxml(buf)!);
        assert.ok(xml.includes('a &amp; b &lt;c&gt; &quot;d&quot;'));
        assert.ok(!xml.includes('<c>'));
    });
});
