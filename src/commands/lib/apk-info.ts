//
//  apk-info.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-08-18
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  The Android counterpart to app-info.ts: everything we can learn about an
//  unpacked APK, and the Markdown document we render from it.
//

import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { execFile } from 'child_process';
import {
    AxmlDocument, AxmlNode, ResType,
    parseAxml, axmlToString, attr, findAttr, boolAttr, children, walk,
} from './axml';
import { parseArsc, ResourceTable } from './arsc';

/** The directory suffix an unpacked APK gets, mirroring iOS's `.app`. */
export const kUnpackedApkSuffix = '.unpacked';

/** The decoded manifest we write alongside the binary one when unpacking. */
export const kDecodedManifestName = 'AndroidManifest.decoded.xml';

/** True if `dirPath` looks like a directory we unpacked an APK into. */
export function isUnpackedApk(dirPath: string): boolean {
    return dirPath.toLowerCase().endsWith(kUnpackedApkSuffix);
}

/** A declared component (activity/service/receiver/provider). */
export interface ApkComponent {
    kind: 'activity' | 'service' | 'receiver' | 'provider';
    name: string;
    exported: boolean;
    /** Set when `exported` was inferred from an intent-filter rather than declared. */
    impliedExport: boolean;
    permission?: string;
}

/** A deep link the app advertises via an intent-filter. */
export interface ApkDeepLink {
    scheme: string;
    host?: string;
    path?: string;
    /** The component that declares it. */
    component: string;
}

/** Native libraries, grouped by ABI. */
export interface ApkNativeLibs {
    abi: string;
    libs: string[];
}

/** How the APK is signed. */
export interface ApkSigning {
    /** v1 (JAR) signature files under META-INF. */
    v1: boolean;
    /** v2/v3 APK Signing Block, detected in the archive itself. */
    v2Plus?: boolean;
    /** Subject of the signing certificate, when we could read it. */
    subject?: string;
    /** SHA-256 fingerprint of the signing certificate. */
    sha256?: string;
    /** True when the certificate's subject and issuer match (self-signed). */
    selfSigned?: boolean;
}

/** Engineering-relevant fields pulled from AndroidManifest.xml. */
export interface ManifestDetails {
    minSdk?: string;
    targetSdk?: string;
    compileSdk?: string;
    installLocation?: string;
    sharedUserId?: string;
    /** Platform permissions, humanized, e.g. "Camera" for android.permission.CAMERA. */
    permissions: { label: string; description: string }[];
    /** Permissions the app defines or requests outside the android.permission namespace. */
    customPermissions: string[];
    /** <uses-feature> entries. */
    features: { name: string; required: boolean }[];
    urlSchemes: string[];
    deepLinks: ApkDeepLink[];
    exportedComponents: ApkComponent[];
    componentCounts: { activities: number; services: number; receivers: number; providers: number };
    launcherActivity?: string;
    debuggable?: boolean;
    allowBackup?: boolean;
    usesCleartextTraffic?: boolean;
    networkSecurityConfig?: string;
    localizations: string[];
}

/** Bundle identity fields derived purely from the manifest and resource table. */
export interface ApkIdentity {
    name: string;
    packageName?: string;
    version?: string;
    versionCode?: string;
}

/** Identity + manifest details, without the heavier probes. */
export interface ApkTreeInfo extends ApkIdentity {
    unpackedPath: string;
    manifest: ManifestDetails;
    nativeLibs: ApkNativeLibs[];
    dexFiles: string[];
    /** Absolute path to the binary AndroidManifest.xml, if present. */
    manifestPath?: string;
    /** Absolute path to the decoded manifest we wrote, if present. */
    decodedManifestPath?: string;
}

/** Everything we display about an unpacked APK. */
export interface ApkInfo extends ApkTreeInfo {
    architectures: string[];
    notableSDKs: string[];
    signing: ApkSigning;
    iconDataUri?: string;
}

/** Run a command and capture stdout. Resolves with '' on non-zero exit unless `strict`. */
function execCapture(cmd: string, args: string[], strict = false): Promise<string> {
    return new Promise((resolve, reject) => {
        execFile(cmd, args, { maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
            if (error && strict) {
                reject(new Error(stderr?.toString() || error.message));
            } else {
                resolve(stdout?.toString() ?? '');
            }
        });
    });
}

// Manifest & resources //

/** Absolute path to the APK's binary manifest, if present. */
export function manifestPath(unpackedPath: string): string | undefined {
    const manifest = path.join(unpackedPath, 'AndroidManifest.xml');
    return fs.existsSync(manifest) ? manifest : undefined;
}

/** Decode the binary manifest of an unpacked APK. */
export function readManifest(unpackedPath: string): AxmlDocument | undefined {
    const file = manifestPath(unpackedPath);
    if (!file) return undefined;
    try {
        return parseAxml(fs.readFileSync(file));
    } catch {
        return undefined;
    }
}

/** Load the APK's resource table, if it has one. */
export function readResourceTable(unpackedPath: string): ResourceTable | undefined {
    const arsc = path.join(unpackedPath, 'resources.arsc');
    if (!fs.existsSync(arsc)) return undefined;
    try {
        return parseArsc(fs.readFileSync(arsc));
    } catch {
        return undefined;
    }
}

/**
 * Resolve an attribute that may be either a literal or a resource reference,
 * consulting the resource table for the latter.
 */
function resolveAttr(node: AxmlNode | undefined, name: string, table?: ResourceTable): string | undefined {
    if (!node) return undefined;
    const a = findAttr(node, name);
    if (!a) return undefined;
    if (a.type === ResType.REFERENCE) {
        return table?.resolveString(a.data) ?? a.value;
    }
    return a.value;
}

// Components & intents //

const COMPONENT_TAGS: { tag: string; kind: ApkComponent['kind'] }[] = [
    { tag: 'activity', kind: 'activity' },
    { tag: 'activity-alias', kind: 'activity' },
    { tag: 'service', kind: 'service' },
    { tag: 'receiver', kind: 'receiver' },
    { tag: 'provider', kind: 'provider' },
];

/** Shorten `com.example.app.ui.MainActivity` relative to the app's package. */
function shortComponentName(name: string, packageName?: string): string {
    if (!name) return '(unnamed)';
    if (packageName && name.startsWith(`${packageName}.`)) return name.slice(packageName.length);
    return name;
}

/**
 * Collect every declared component, noting which are reachable by other apps.
 * A component with an intent-filter is exported by default on older targets,
 * so that case is reported as an implied export rather than a declared one.
 */
function collectComponents(app: AxmlNode | undefined, packageName?: string): {
    exported: ApkComponent[];
    counts: ManifestDetails['componentCounts'];
    launcher?: string;
} {
    const exported: ApkComponent[] = [];
    const counts = { activities: 0, services: 0, receivers: 0, providers: 0 };
    let launcher: string | undefined;

    if (!app) return { exported, counts };

    for (const { tag, kind } of COMPONENT_TAGS) {
        for (const node of children(app, tag)) {
            if (kind === 'activity') counts.activities++;
            else if (kind === 'service') counts.services++;
            else if (kind === 'receiver') counts.receivers++;
            else counts.providers++;

            const name = attr(node, 'name') ?? '';
            const filters = children(node, 'intent-filter');
            const declared = boolAttr(node, 'exported');

            // Note the launcher activity while we're walking the filters.
            for (const filter of filters) {
                const isMain = children(filter, 'action')
                    .some(a => attr(a, 'name') === 'android.intent.action.MAIN');
                const isLauncher = children(filter, 'category')
                    .some(c => attr(c, 'name') === 'android.intent.category.LAUNCHER');
                if (isMain && isLauncher) launcher = name;
            }

            const impliedExport = declared === undefined && filters.length > 0;
            if (declared === true || impliedExport) {
                exported.push({
                    kind,
                    name: shortComponentName(name, packageName),
                    exported: true,
                    impliedExport,
                    permission: attr(node, 'permission'),
                });
            }
        }
    }

    return { exported, counts, launcher };
}

/**
 * Pull URL schemes and deep links out of the manifest's intent-filters.
 *
 * Only <data> inside an <intent-filter> counts: a <queries> block also holds
 * <data> elements, but those declare which *other* apps this one wants to see,
 * not links it handles itself.
 */
function collectDeepLinks(root: AxmlNode, packageName?: string): { schemes: string[]; links: ApkDeepLink[] } {
    const schemes = new Set<string>();
    const links: ApkDeepLink[] = [];

    // Track the enclosing component so each link can name its owner.
    const visit = (node: AxmlNode, owner: string, inFilter: boolean) => {
        if (node.name === 'queries') return;

        const isComponent = COMPONENT_TAGS.some(c => c.tag === node.name);
        const nextOwner = isComponent ? shortComponentName(attr(node, 'name') ?? '', packageName) : owner;
        const nextInFilter = inFilter || node.name === 'intent-filter';

        if (node.name === 'data' && nextInFilter) {
            const scheme = attr(node, 'scheme');
            if (scheme) {
                schemes.add(scheme);
                links.push({
                    scheme,
                    host: attr(node, 'host'),
                    path: attr(node, 'path') ?? attr(node, 'pathPrefix') ?? attr(node, 'pathPattern'),
                    component: nextOwner,
                });
            }
        }

        for (const child of node.children) visit(child, nextOwner, nextInFilter);
    };

    visit(root, '', false);
    return { schemes: [...schemes].sort(), links };
}

/** Humanize `android.permission.ACCESS_FINE_LOCATION` → "Access Fine Location". */
function humanizePermission(name: string): string {
    const leaf = name.split('.').pop() ?? name;
    return leaf
        .split('_')
        .map(word => word.charAt(0) + word.slice(1).toLowerCase())
        .join(' ');
}

/** Extract the fields we care about from a decoded manifest. */
function extractManifestDetails(
    doc: AxmlDocument, packageName: string | undefined, table?: ResourceTable,
): ManifestDetails {
    const root = doc.root;
    const app = children(root, 'application')[0];
    const usesSdk = children(root, 'uses-sdk')[0];

    const requested = children(root, 'uses-permission')
        .concat(children(root, 'uses-permission-sdk-23'))
        .map(node => attr(node, 'name') ?? '')
        .filter(Boolean);

    const platform = [...new Set(requested.filter(p => p.startsWith('android.permission.')))].sort();
    const custom = [...new Set(requested.filter(p => !p.startsWith('android.permission.')))].sort();

    const features = children(root, 'uses-feature').map(node => ({
        name: attr(node, 'name') ?? attr(node, 'glEsVersion') ?? '(unnamed)',
        required: boolAttr(node, 'required') ?? true,
    }));

    const { exported, counts, launcher } = collectComponents(app, packageName);
    const { schemes, links } = collectDeepLinks(root, packageName);

    // compileSdkVersion rides on the root as a plain (non-namespaced) attribute
    // in most builds; fall back to the namespaced form.
    const compileSdk = attr(root, 'compileSdkVersion') ?? attr(root, 'platformBuildVersionCode');

    return {
        minSdk: usesSdk ? attr(usesSdk, 'minSdkVersion') : undefined,
        targetSdk: usesSdk ? attr(usesSdk, 'targetSdkVersion') : undefined,
        compileSdk,
        installLocation: attr(root, 'installLocation'),
        sharedUserId: attr(root, 'sharedUserId'),
        permissions: platform.map(p => ({ label: humanizePermission(p), description: p })),
        customPermissions: custom,
        features,
        urlSchemes: schemes,
        deepLinks: links,
        exportedComponents: exported,
        componentCounts: counts,
        launcherActivity: launcher ? shortComponentName(launcher, packageName) : undefined,
        debuggable: app ? boolAttr(app, 'debuggable') : undefined,
        allowBackup: app ? boolAttr(app, 'allowBackup') : undefined,
        usesCleartextTraffic: app ? boolAttr(app, 'usesCleartextTraffic') : undefined,
        networkSecurityConfig: app ? resolveAttr(app, 'networkSecurityConfig', table) : undefined,
        // Filled in by the caller, which knows the unpacked path.
        localizations: [],
    };
}

/**
 * Locales the APK ships resources for. A compiled APK keeps these in its
 * resource table; a decompiled one (apktool) has res/values-xx folders
 * instead, so both sources are merged.
 */
function localizations(unpackedPath: string, table?: ResourceTable): string[] {
    const locales = new Set<string>(table?.locales ?? []);

    try {
        for (const entry of fs.readdirSync(path.join(unpackedPath, 'res'), { withFileTypes: true })) {
            if (!entry.isDirectory()) continue;
            // "values-fr", "values-pt-rBR", "values-b+sr+Latn"
            const match = entry.name.match(/^values-((?:b\+[\w+]+)|(?:[a-z]{2,3}(?:-r[A-Z]{2})?))(?:-|$)/);
            if (match) locales.add(match[1]);
        }
    } catch { /* no res dir */ }

    return [...locales].sort();
}

// Native libraries, DEX, and SDK detection //

/** Native libraries in the APK, grouped by ABI directory. */
export function listNativeLibs(unpackedPath: string): ApkNativeLibs[] {
    const libDir = path.join(unpackedPath, 'lib');
    const groups: ApkNativeLibs[] = [];

    let abis: fs.Dirent[];
    try {
        abis = fs.readdirSync(libDir, { withFileTypes: true });
    } catch {
        return [];
    }

    for (const abi of abis) {
        if (!abi.isDirectory()) continue;
        try {
            const libs = fs.readdirSync(path.join(libDir, abi.name))
                .filter(name => name.endsWith('.so'))
                .sort((a, b) => a.localeCompare(b));
            if (libs.length) groups.push({ abi: abi.name, libs });
        } catch { /* skip unreadable ABI dirs */ }
    }

    groups.sort((a, b) => a.abi.localeCompare(b.abi));
    return groups;
}

/** Absolute paths to the APK's DEX files, in classes/classes2/... order. */
export function listDexFiles(unpackedPath: string): string[] {
    try {
        return fs.readdirSync(unpackedPath)
            .filter(name => /^classes\d*\.dex$/i.test(name))
            .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
            .map(name => path.join(unpackedPath, name));
    } catch {
        return [];
    }
}

/** Identify notable third-party SDKs from the native libraries and assets. */
function notableSDKs(unpackedPath: string, nativeLibs: ApkNativeLibs[]): string[] {
    const libs = nativeLibs.flatMap(g => g.libs.map(l => l.toLowerCase()));
    const has = (needle: string) => libs.some(l => l.includes(needle));
    const hasAsset = (name: string) => fs.existsSync(path.join(unpackedPath, 'assets', name));

    const found: string[] = [];
    if (has('flutter')) found.push('Flutter');
    if (has('hermes') || has('reactnative') || has('react_native') || hasAsset('index.android.bundle')) {
        found.push('React Native');
    }
    if (has('unity')) found.push('Unity');
    if (has('mono') || has('xamarin')) found.push('Xamarin');
    if (hasAsset('www') || hasAsset('cordova.js')) found.push('Cordova');
    if (hasAsset('capacitor.config.json')) found.push('Capacitor');
    if (has('datadog')) found.push('Datadog');
    return found;
}

// Signing //

/** Read what we can about how the APK was signed. */
async function detectSigning(unpackedPath: string, apkPath?: string): Promise<ApkSigning> {
    const metaInf = path.join(unpackedPath, 'META-INF');
    let certFiles: string[] = [];
    try {
        certFiles = fs.readdirSync(metaInf).filter(name => /\.(rsa|dsa|ec)$/i.test(name));
    } catch { /* no META-INF */ }

    const signing: ApkSigning = { v1: certFiles.length > 0 };

    // v2/v3 signatures live in the APK Signing Block, which only exists in the
    // archive itself — the unpacked tree can't tell us about them.
    if (apkPath && fs.existsSync(apkPath)) {
        try {
            const bytes = fs.readFileSync(apkPath);
            signing.v2Plus = bytes.includes('APK Sig Block 42');
        } catch { /* unreadable archive */ }
    }

    if (certFiles.length > 0) {
        const certPath = path.join(metaInf, certFiles[0]);
        try {
            const out = await execCapture('sh', ['-c',
                `openssl pkcs7 -inform DER -in '${certPath}' -print_certs 2>/dev/null | ` +
                `openssl x509 -noout -subject -issuer -fingerprint -sha256 2>/dev/null`
            ]);
            const subject = out.match(/^subject=\s*(.+)$/m)?.[1]?.trim();
            const issuer = out.match(/^issuer=\s*(.+)$/m)?.[1]?.trim();
            const fingerprint = out.match(/Fingerprint=([0-9A-F:]+)/i)?.[1];

            signing.subject = subject;
            signing.sha256 = fingerprint;
            if (subject && issuer) signing.selfSigned = subject === issuer;
        } catch { /* openssl missing or the cert is unreadable */ }
    }

    return signing;
}

// Icon //

/**
 * Resolve the launcher icon to a PNG data URI. Adaptive icons point at an XML
 * drawable, so when we land on one we follow its foreground/background
 * references back to a real bitmap.
 */
async function resolveIconDataUri(
    unpackedPath: string, app: AxmlNode | undefined, table?: ResourceTable,
): Promise<string | undefined> {
    if (!app || !table) return undefined;

    const iconAttr = findAttr(app, 'icon') ?? findAttr(app, 'roundIcon');
    if (!iconAttr) return undefined;

    let file = iconAttr.type === ResType.REFERENCE
        ? table.resolveFile(iconAttr.data)
        : iconAttr.value;

    // Adaptive icon: an XML drawable wrapping foreground/background layers.
    if (file && file.toLowerCase().endsWith('.xml')) {
        file = resolveAdaptiveIcon(unpackedPath, file, table);
    }

    if (!file) return undefined;

    const source = path.join(unpackedPath, file);
    if (!fs.existsSync(source)) return undefined;

    // WebP and crushed PNGs both need normalizing before a webview will take them.
    const normalized = path.join(os.tmpdir(), `tweakstudio-apk-icon-${Date.now()}.png`);
    try {
        await execCapture('sips', ['-s', 'format', 'png', source, '--out', normalized], true);
        const bytes = fs.readFileSync(normalized);
        fs.unlinkSync(normalized);
        return `data:image/png;base64,${bytes.toString('base64')}`;
    } catch {
        return undefined;
    }
}

/** Follow an adaptive-icon XML to the bitmap behind its foreground layer. */
function resolveAdaptiveIcon(unpackedPath: string, xmlRelPath: string, table: ResourceTable): string | undefined {
    try {
        const doc = parseAxml(fs.readFileSync(path.join(unpackedPath, xmlRelPath)));
        if (!doc) return undefined;

        // Prefer the foreground layer; fall back to any drawable reference.
        const candidates: number[] = [];
        walk(doc.root, node => {
            const drawable = node.attributes.find(a => a.name === 'drawable' || a.name === 'src');
            if (!drawable || drawable.type !== ResType.REFERENCE) return;
            if (node.name === 'foreground') candidates.unshift(drawable.data);
            else candidates.push(drawable.data);
        });

        for (const resId of candidates) {
            const resolved = table.resolveFile(resId);
            // Guard against an XML that points at another XML.
            if (resolved && !resolved.toLowerCase().endsWith('.xml')) return resolved;
        }
    } catch { /* unreadable or not AXML */ }
    return undefined;
}

// Gathering //

function buildIdentity(doc: AxmlDocument, unpackedPath: string, table?: ResourceTable): ApkIdentity {
    const root = doc.root;
    const app = children(root, 'application')[0];
    const packageName = attr(root, 'package');

    const label = resolveAttr(app, 'label', table);
    const versionName = attr(root, 'versionName');
    const versionCode = attr(root, 'versionCode');

    // Fall back through label → package → folder name for the display name.
    const fallback = path.basename(unpackedPath, kUnpackedApkSuffix);
    const name = (label && !label.startsWith('@')) ? label : (packageName ?? fallback);

    return {
        name,
        packageName,
        version: versionName && versionCode && versionCode !== versionName
            ? `${versionName} (${versionCode})`
            : (versionName ?? versionCode),
        versionCode,
    };
}

/**
 * Lighter gather for the tree view: decodes the manifest and resource table
 * only, skipping the icon (sips) and signing (openssl) probes that just the
 * info document needs.
 */
export async function gatherApkTreeInfo(unpackedPath: string): Promise<ApkTreeInfo> {
    const doc = readManifest(unpackedPath);
    const table = readResourceTable(unpackedPath);
    const nativeLibs = listNativeLibs(unpackedPath);
    const dexFiles = listDexFiles(unpackedPath);

    const decoded = path.join(unpackedPath, kDecodedManifestName);

    if (!doc) {
        return {
            unpackedPath,
            name: path.basename(unpackedPath, kUnpackedApkSuffix),
            manifest: emptyManifestDetails(),
            nativeLibs,
            dexFiles,
            manifestPath: manifestPath(unpackedPath),
            decodedManifestPath: fs.existsSync(decoded) ? decoded : undefined,
        };
    }

    const identity = buildIdentity(doc, unpackedPath, table);
    const manifest = extractManifestDetails(doc, identity.packageName, table);
    manifest.localizations = localizations(unpackedPath, table);

    return {
        unpackedPath,
        ...identity,
        manifest,
        nativeLibs,
        dexFiles,
        manifestPath: manifestPath(unpackedPath),
        decodedManifestPath: fs.existsSync(decoded) ? decoded : undefined,
    };
}

function emptyManifestDetails(): ManifestDetails {
    return {
        permissions: [],
        customPermissions: [],
        features: [],
        urlSchemes: [],
        deepLinks: [],
        exportedComponents: [],
        componentCounts: { activities: 0, services: 0, receivers: 0, providers: 0 },
        localizations: [],
    };
}

/**
 * Gather everything we can about an unpacked APK. Pass `apkPath` when the
 * original archive is still around — v2/v3 signature detection needs it.
 */
export async function gatherApkInfo(unpackedPath: string, apkPath?: string): Promise<ApkInfo> {
    const base = await gatherApkTreeInfo(unpackedPath);
    const doc = readManifest(unpackedPath);
    const table = readResourceTable(unpackedPath);
    const app = doc ? children(doc.root, 'application')[0] : undefined;

    const [signing, iconDataUri] = await Promise.all([
        detectSigning(unpackedPath, apkPath),
        resolveIconDataUri(unpackedPath, app, table),
    ]);

    return {
        ...base,
        architectures: base.nativeLibs.map(g => g.abi),
        notableSDKs: notableSDKs(unpackedPath, base.nativeLibs),
        signing,
        iconDataUri,
    };
}

// Rendering //

/** Render the gathered APK info as a Markdown document, followed by any `extraSections`. */
export function renderApkInfoMarkdown(apk: ApkInfo, extraSections: string[] = []): string {
    const lines: string[] = [];
    const na = '_n/a_';

    // Header: icon + name + package
    if (apk.iconDataUri) {
        lines.push(`<img src="${apk.iconDataUri}" alt="app icon" width="72" height="72" align="left" style="margin-right:12px;border-radius:16px" />`);
        lines.push('');
    }
    lines.push(`# ${apk.name}`);
    lines.push('');
    if (apk.packageName) lines.push(`\`${apk.packageName}\``);
    lines.push('');

    // Overview table — package & binary facts at a glance
    const totalLibs = apk.nativeLibs.reduce((sum, g) => sum + g.libs.length, 0);
    lines.push('| | |');
    lines.push('|---|---|');
    lines.push(`| **Version** | ${apk.version ?? na} |`);
    if (apk.architectures.length) lines.push(`| **ABIs** | ${apk.architectures.join(', ')} |`);
    lines.push(`| **Native libraries** | ${totalLibs} |`);
    lines.push(`| **DEX files** | ${apk.dexFiles.length} |`);
    if (apk.notableSDKs.length) lines.push(`| **Notable SDKs** | ${apk.notableSDKs.join(', ')} |`);
    lines.push(`| **Signing** | ${describeSigning(apk.signing)} |`);
    lines.push('');

    // Files
    lines.push('### Files');
    lines.push('');
    if (apk.manifestPath) lines.push(`- [AndroidManifest.xml](./AndroidManifest.xml) (binary)`);
    if (apk.decodedManifestPath) lines.push(`- [${kDecodedManifestName}](./${kDecodedManifestName}) (decoded)`);
    for (const dex of apk.dexFiles) lines.push(`- [${path.basename(dex)}](./${path.basename(dex)})`);
    lines.push('');

    renderManifestSection(apk, lines);
    renderSecuritySection(apk, lines);
    renderNativeSection(apk, lines);
    for (const section of extraSections) lines.push(section.trimEnd(), '');

    lines.push('---');
    lines.push('_Generated by Tweak Studio._');
    lines.push('');

    return lines.join('\n');
}

function describeSigning(signing: ApkSigning): string {
    const schemes: string[] = [];
    if (signing.v1) schemes.push('v1');
    if (signing.v2Plus) schemes.push('v2/v3');
    if (schemes.length === 0) return '⚠️ No signature found';

    const selfSigned = signing.selfSigned ? ' · self-signed' : '';
    return `${schemes.join(' + ')}${selfSigned}`;
}

/** Render engineering-relevant manifest fields. */
function renderManifestSection(apk: ApkInfo, lines: string[]): void {
    const na = '_n/a_';
    const m = apk.manifest;

    lines.push('### Manifest');
    lines.push('');
    lines.push(`- **Minimum SDK:** ${m.minSdk ?? na}`);
    lines.push(`- **Target SDK:** ${m.targetSdk ?? na}`);
    if (m.compileSdk) lines.push(`- **Compiled against SDK:** ${m.compileSdk}`);
    if (m.launcherActivity) lines.push(`- **Launcher activity:** \`${m.launcherActivity}\``);
    if (m.sharedUserId) lines.push(`- **Shared user ID:** \`${m.sharedUserId}\``);
    lines.push(
        `- **Components:** ${m.componentCounts.activities} activities, ` +
        `${m.componentCounts.services} services, ${m.componentCounts.receivers} receivers, ` +
        `${m.componentCounts.providers} providers`
    );
    if (m.urlSchemes.length) lines.push(`- **URL schemes:** ${m.urlSchemes.map(s => `\`${s}\``).join(', ')}`);
    if (m.features.length) {
        const required = m.features.filter(f => f.required).length;
        lines.push(`- **Device features:** ${m.features.length} (${required} required)`);
    }
    if (m.localizations.length) {
        lines.push(`- **Localizations (${m.localizations.length}):** ${m.localizations.join(', ')}`);
    }
    lines.push('');

    if (m.permissions.length) {
        lines.push(`**Permissions requested (${m.permissions.length})**`);
        lines.push('');
        for (const p of m.permissions) lines.push(`- **${p.label}** — \`${p.description}\``);
        lines.push('');
    }

    if (m.customPermissions.length) {
        lines.push(`**Non-platform permissions (${m.customPermissions.length})**`);
        lines.push('');
        for (const p of m.customPermissions) lines.push(`- \`${p}\``);
        lines.push('');
    }

    if (m.deepLinks.length) {
        lines.push(`**Deep links (${m.deepLinks.length})**`);
        lines.push('');
        for (const link of m.deepLinks) {
            const target = `${link.scheme}://${link.host ?? ''}${link.path ?? ''}`;
            lines.push(`- \`${target}\` → \`${link.component}\``);
        }
        lines.push('');
    }
}

/** Render the flags an assessor checks first. */
function renderSecuritySection(apk: ApkInfo, lines: string[]): void {
    const m = apk.manifest;

    lines.push('### Security posture');
    lines.push('');
    lines.push(`- **Debuggable:** ${m.debuggable ? '⚠️ Yes' : 'No'}`);
    lines.push(`- **Allows backup:** ${m.allowBackup === false ? 'No' : (m.allowBackup ? '⚠️ Yes' : 'Default (yes)')}`);
    if (m.usesCleartextTraffic !== undefined) {
        lines.push(`- **Cleartext traffic:** ${m.usesCleartextTraffic ? '⚠️ Allowed' : 'Blocked'}`);
    }
    if (m.networkSecurityConfig) {
        lines.push(`- **Network security config:** \`${m.networkSecurityConfig}\``);
    }
    if (apk.signing.subject) lines.push(`- **Signing certificate:** ${apk.signing.subject}`);
    if (apk.signing.sha256) lines.push(`- **SHA-256:** \`${apk.signing.sha256}\``);
    lines.push('');

    if (m.exportedComponents.length) {
        const implied = m.exportedComponents.filter(c => c.impliedExport).length;
        lines.push(
            `**Exported components (${m.exportedComponents.length})** — reachable by other apps` +
            `${implied ? `; ${implied} exported implicitly by an intent-filter` : ''}.`
        );
        lines.push('');
        for (const c of m.exportedComponents) {
            const guard = c.permission ? ` — guarded by \`${c.permission}\`` : '';
            const how = c.impliedExport ? ' _(implied)_' : '';
            lines.push(`- **${c.kind}** \`${c.name}\`${how}${guard}`);
        }
        lines.push('');
    }
}

/** Render native libraries grouped by ABI. */
function renderNativeSection(apk: ApkInfo, lines: string[]): void {
    if (apk.nativeLibs.length === 0) return;

    lines.push('### Native libraries');
    lines.push('');
    for (const group of apk.nativeLibs) {
        lines.push(`**${group.abi}** (${group.libs.length})`);
        lines.push('');
        for (const lib of group.libs) lines.push(`- \`${lib}\``);
        lines.push('');
    }
}

/**
 * Render the info document for an unpacked APK and write it into the
 * directory. Returns the absolute path to the written file.
 */
export function writeApkInfoDoc(apk: ApkInfo, extraSections: string[] = []): string {
    // Same filename as the iOS document so both platforms read the same way.
    const docPath = path.join(apk.unpackedPath, 'AppInfo.md');
    fs.writeFileSync(docPath, renderApkInfoMarkdown(apk, extraSections), 'utf8');
    return docPath;
}

/** Decode an APK's binary manifest to readable XML. Returns the text, if we could. */
export function decodeManifest(unpackedPath: string): string | undefined {
    const doc = readManifest(unpackedPath);
    return doc ? axmlToString(doc) : undefined;
}
