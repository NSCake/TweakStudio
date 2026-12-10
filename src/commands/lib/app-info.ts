//
//  app-info.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-07-24
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { execFile } from 'child_process';

/** The filename of the generated info document written into a .app bundle. */
export const kAppInfoDocName = 'AppInfo.md';

/** Engineering-relevant fields pulled from Info.plist. */
export interface InfoPlistDetails {
    deviceFamily?: string;
    urlSchemes: string[];
    backgroundModes: string[];
    /** NSAppTransportSecurity → NSAllowsArbitraryLoads (summary for the doc). */
    atsArbitraryLoads?: boolean;
    /** The full raw NSAppTransportSecurity dictionary, if present. */
    ats?: any;
    /** NS*UsageDescription keys, humanized, with their prompt strings. */
    permissions: { label: string; description: string }[];
    requiredCapabilities: string[];
    localizations: string[];
    usesNonExemptEncryption?: boolean;
}

/** A discovered PrivacyInfo.xcprivacy manifest and who owns it. */
export interface PrivacyManifest {
    path: string;
    /** 'App' for the bundle's own manifest, otherwise the owning framework/extension/bundle name. */
    owner: string;
}

/** Everything we display about an unpacked .app bundle. */
export interface AppInfo {
    appPath: string;
    name: string;
    bundleId?: string;
    version?: string;
    executable?: string;
    mainBinaryPath?: string;
    minOS?: string;
    xcode?: string;
    sdk?: string;
    architectures: string[];
    encrypted?: boolean;
    frameworkCount: number;
    notableSDKs: string[];
    info: InfoPlistDetails;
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

/**
 * Read a plist (binary or XML) as a JS object via python3's plistlib, which
 * is more forgiving than `plutil -convert json` (it tolerates <data>/<date>).
 */
export async function readPlist(plistPath: string): Promise<any | undefined> {
    if (!fs.existsSync(plistPath)) return undefined;
    const script =
        'import sys,plistlib,json; print(json.dumps(plistlib.load(open(sys.argv[1],"rb")), default=str))';
    try {
        const out = await execCapture('python3', ['-c', script, plistPath], true);
        return JSON.parse(out);
    } catch {
        return undefined;
    }
}

/** Absolute path to the app's main Mach-O binary, if it exists. */
export function mainBinaryPath(appPath: string, executable?: string): string | undefined {
    if (!executable) return undefined;
    const binary = path.join(appPath, executable);
    return fs.existsSync(binary) ? binary : undefined;
}

/** Recursively collect files with the given extension, skipping symlinks. */
function walkForExtension(root: string, ext: string, out: string[]): void {
    let entries: fs.Dirent[];
    try {
        entries = fs.readdirSync(root, { withFileTypes: true });
    } catch {
        return;
    }
    for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const full = path.join(root, entry.name);
        if (entry.isDirectory()) walkForExtension(full, ext, out);
        else if (entry.isFile() && entry.name.endsWith(ext)) out.push(full);
    }
}

/** Classify a privacy manifest by the deepest .framework/.appex/.bundle that contains it. */
function privacyOwner(appPath: string, manifestPath: string): string {
    const rel = path.relative(appPath, manifestPath);
    const parts = rel.split(path.sep);
    if (parts.length === 1) return 'App'; // manifest sits at the bundle root

    let container: string | undefined;
    for (const part of parts) {
        if (part.endsWith('.framework')) container = part;
        else if (part.endsWith('.appex')) container = `Extension: ${part}`;
        else if (part.endsWith('.bundle')) container = `Bundle: ${part}`;
    }
    return container ?? path.dirname(rel);
}

/**
 * Discover every PrivacyInfo.xcprivacy manifest in the bundle (the app's own
 * plus any inside frameworks/extensions/bundles), labeled by owner. The app's
 * own manifest sorts first, the rest alphabetically by owner.
 */
export function findPrivacyManifests(appPath: string): PrivacyManifest[] {
    const files: string[] = [];
    walkForExtension(appPath, '.xcprivacy', files);

    const manifests = files.map(file => ({ path: file, owner: privacyOwner(appPath, file) }));
    manifests.sort((a, b) => {
        if (a.owner === 'App') return -1;
        if (b.owner === 'App') return 1;
        return a.owner.localeCompare(b.owner);
    });
    return manifests;
}

/** List the app's embedded frameworks (absolute paths to *.framework dirs). */
export function listFrameworks(appPath: string): string[] {
    const frameworksDir = path.join(appPath, 'Frameworks');
    try {
        return fs.readdirSync(frameworksDir)
            .filter(name => name.endsWith('.framework'))
            .map(name => path.join(frameworksDir, name))
            .sort((a, b) => path.basename(a).localeCompare(path.basename(b)));
    } catch {
        return [];
    }
}

/** Format DTXcode ("2620") + DTXcodeBuild ("17C52") into e.g. "Xcode 26.2 (17C52)". */
function formatXcodeVersion(dtxcode?: string, build?: string): string | undefined {
    if (!dtxcode) return build ? `Build ${build}` : undefined;

    const s = String(dtxcode).padStart(4, '0');
    const major = parseInt(s.slice(0, s.length - 2), 10);
    const minor = parseInt(s[s.length - 2], 10);
    const patch = parseInt(s[s.length - 1], 10);
    let version = `${major}.${minor}`;
    if (patch) version += `.${patch}`;

    return build ? `Xcode ${version} (${build})` : `Xcode ${version}`;
}

/** Collect candidate icon base names from an Info.plist dictionary. */
function iconBaseNames(info: any): string[] {
    const names = new Set<string>();

    const collect = (icons: any) => {
        const primary = icons?.CFBundlePrimaryIcon;
        for (const f of primary?.CFBundleIconFiles ?? []) names.add(f);
        if (primary?.CFBundleIconName) names.add(primary.CFBundleIconName);
    };

    collect(info?.CFBundleIcons);
    collect(info?.['CFBundleIcons~ipad']);
    for (const f of info?.CFBundleIconFiles ?? []) names.add(f);

    return [...names];
}

/**
 * Resolve the app icon to a normalized PNG data URI. iOS ships the primary
 * icon as loose PNGs at the bundle root even when an Assets.car is present;
 * we pick the highest-resolution match and normalize it through `sips`
 * (which also un-crushes Apple's CgBI-optimized PNGs).
 */
async function resolveIconDataUri(appPath: string, info: any): Promise<string | undefined> {
    let rootEntries: string[];
    try {
        rootEntries = fs.readdirSync(appPath);
    } catch {
        return undefined;
    }

    const bases = iconBaseNames(info);
    const isCandidate = (file: string): boolean => {
        if (!file.toLowerCase().endsWith('.png')) return false;
        if (bases.some(b => file.startsWith(b))) return true;
        // Fallback heuristics when Info.plist doesn't name the icon
        return /^appicon.*\.png$/i.test(file) || /^icon.*\.png$/i.test(file);
    };

    const candidates = rootEntries.filter(isCandidate);
    if (candidates.length === 0) return undefined;

    // Score by encoded pixel dimension × scale so we pick the sharpest icon.
    const score = (file: string): number => {
        const dim = file.match(/(\d+)x\d+/);
        const scale = file.match(/@(\d)x/);
        return (dim ? parseInt(dim[1], 10) : 1) * (scale ? parseInt(scale[1], 10) : 1);
    };
    candidates.sort((a, b) => score(b) - score(a));

    const source = path.join(appPath, candidates[0]);
    const normalized = path.join(os.tmpdir(), `tweakstudio-icon-${Date.now()}.png`);

    try {
        await execCapture('sips', ['-s', 'format', 'png', source, '--out', normalized], true);
        const bytes = fs.readFileSync(normalized);
        fs.unlinkSync(normalized);
        return `data:image/png;base64,${bytes.toString('base64')}`;
    } catch {
        return undefined;
    }
}

/** Extract engineering-relevant fields from an Info.plist dictionary. */
function extractInfoDetails(info: any): InfoPlistDetails {
    const deviceFamilyNames: Record<number, string> = { 1: 'iPhone', 2: 'iPad', 3: 'Apple TV', 4: 'Apple Watch', 6: 'Mac' };
    const deviceFamily = Array.isArray(info?.UIDeviceFamily)
        ? info.UIDeviceFamily.map((n: number) => deviceFamilyNames[n] ?? `Family ${n}`).join(', ')
        : undefined;

    const urlSchemes: string[] = [];
    for (const type of info?.CFBundleURLTypes ?? []) {
        for (const scheme of type?.CFBundleURLSchemes ?? []) urlSchemes.push(String(scheme));
    }

    // Humanize e.g. "NSBluetoothAlwaysUsageDescription" → "Bluetooth Always"
    const permissions = Object.keys(info ?? {})
        .filter(k => /UsageDescription$/.test(k))
        .sort()
        .map(key => {
            const label = key
                .replace(/^NS/, '')
                .replace(/UsageDescription$/, '')
                .replace(/([a-z])([A-Z])/g, '$1 $2')
                .trim();
            return { label, description: String(info[key]) };
        });

    const requiredCapabilities = Array.isArray(info?.UIRequiredDeviceCapabilities)
        ? info.UIRequiredDeviceCapabilities.map(String)
        : (info?.UIRequiredDeviceCapabilities && typeof info.UIRequiredDeviceCapabilities === 'object'
            ? Object.keys(info.UIRequiredDeviceCapabilities)
            : []);

    return {
        deviceFamily,
        urlSchemes: [...new Set(urlSchemes)],
        backgroundModes: Array.isArray(info?.UIBackgroundModes) ? info.UIBackgroundModes.map(String) : [],
        atsArbitraryLoads: info?.NSAppTransportSecurity?.NSAllowsArbitraryLoads,
        ats: info?.NSAppTransportSecurity,
        permissions,
        requiredCapabilities,
        localizations: Array.isArray(info?.CFBundleLocalizations) ? info.CFBundleLocalizations.map(String) : [],
        usesNonExemptEncryption: info?.ITSAppUsesNonExemptEncryption,
    };
}

/** Architectures in the main binary via `lipo`. Best-effort. */
async function architectures(binaryPath?: string): Promise<string[]> {
    if (!binaryPath) return [];
    try {
        const out = await execCapture('lipo', ['-archs', binaryPath], true);
        return out.trim().split(/\s+/).filter(Boolean);
    } catch {
        return [];
    }
}

/** Whether the main binary is still FairPlay-encrypted (cryptid 1). Best-effort. */
async function isEncrypted(binaryPath?: string): Promise<boolean | undefined> {
    if (!binaryPath) return undefined;
    try {
        const out = await execCapture('otool', ['-l', binaryPath]);
        const match = out.match(/cryptid\s+(\d+)/);
        if (!match) return undefined;
        return parseInt(match[1], 10) !== 0;
    } catch {
        return undefined;
    }
}

/** Identify notable third-party SDKs from the framework list. */
function notableSDKs(frameworkNames: string[]): string[] {
    const lower = frameworkNames.map(n => n.toLowerCase());
    const found: string[] = [];
    const has = (needle: string) => lower.some(n => n.includes(needle));

    if (has('flutter')) found.push('Flutter');
    if (has('hermes') || has('react')) found.push('React Native');
    if (has('datadog')) found.push('Datadog');
    if (has('cordova')) found.push('Cordova');
    if (has('capacitor')) found.push('Capacitor');
    return found;
}

/** Bundle identity fields derived purely from Info.plist. */
export interface AppIdentity {
    name: string;
    bundleId?: string;
    version?: string;
    executable?: string;
    mainBinaryPath?: string;
    minOS?: string;
    xcode?: string;
    sdk?: string;
}

function buildIdentity(info: any, appPath: string): AppIdentity {
    const executable = info.CFBundleExecutable;
    const shortVersion = info.CFBundleShortVersionString;
    const buildVersion = info.CFBundleVersion;
    const version = shortVersion
        ? (buildVersion && buildVersion !== shortVersion ? `${shortVersion} (${buildVersion})` : shortVersion)
        : buildVersion;

    return {
        name: info.CFBundleDisplayName || info.CFBundleName || path.basename(appPath, '.app'),
        bundleId: info.CFBundleIdentifier,
        version,
        executable,
        mainBinaryPath: mainBinaryPath(appPath, executable),
        minOS: info.MinimumOSVersion,
        xcode: formatXcodeVersion(info.DTXcode, info.DTXcodeBuild),
        sdk: info.DTSDKName || info.DTPlatformVersion,
    };
}

/** Identity + Info.plist details, without the heavier binary/icon probes. */
export interface AppTreeInfo extends AppIdentity {
    info: InfoPlistDetails;
}

/**
 * Lighter gather for the tree view: reads Info.plist only. Skips the icon
 * (sips), architectures (lipo), and encryption (otool) probes that only the
 * info document needs.
 */
export async function gatherAppTreeInfo(appPath: string): Promise<AppTreeInfo> {
    const info = (await readPlist(path.join(appPath, 'Info.plist'))) ?? {};
    const identity = buildIdentity(info, appPath);
    return { ...identity, info: extractInfoDetails(info) };
}

/** Gather everything we can about an unpacked .app bundle (for the info document). */
export async function gatherAppInfo(appPath: string): Promise<AppInfo> {
    const info = (await readPlist(path.join(appPath, 'Info.plist'))) ?? {};
    const identity = buildIdentity(info, appPath);
    const frameworks = listFrameworks(appPath).map(f => path.basename(f));

    const [archs, encrypted, iconDataUri] = await Promise.all([
        architectures(identity.mainBinaryPath),
        isEncrypted(identity.mainBinaryPath),
        resolveIconDataUri(appPath, info),
    ]);

    return {
        appPath,
        ...identity,
        architectures: archs,
        encrypted,
        frameworkCount: frameworks.length,
        notableSDKs: notableSDKs(frameworks),
        info: extractInfoDetails(info),
        iconDataUri,
    };
}

/** Render the gathered info as a Markdown document, followed by any `extraSections`. */
export function renderAppInfoMarkdown(app: AppInfo, extraSections: string[] = []): string {
    const lines: string[] = [];
    const na = '_n/a_';

    // Header: icon + name + bundle id
    if (app.iconDataUri) {
        lines.push(`<img src="${app.iconDataUri}" alt="app icon" width="72" height="72" align="left" style="margin-right:12px;border-radius:16px" />`);
        lines.push('');
    }
    lines.push(`# ${app.name}`);
    lines.push('');
    if (app.bundleId) lines.push(`\`${app.bundleId}\``);
    lines.push('');

    // Overview table — bundle & binary facts at a glance
    lines.push('| | |');
    lines.push('|---|---|');
    lines.push(`| **Version** | ${app.version ?? na} |`);
    if (app.architectures.length) lines.push(`| **Architectures** | ${app.architectures.join(', ')} |`);
    if (app.encrypted !== undefined) {
        lines.push(`| **Main binary** | ${app.encrypted ? '🔒 Encrypted (FairPlay)' : '🔓 Decrypted'} |`);
    }
    lines.push(`| **Frameworks** | ${app.frameworkCount} |`);
    if (app.notableSDKs.length) lines.push(`| **Notable SDKs** | ${app.notableSDKs.join(', ')} |`);
    lines.push('');

    // Files
    lines.push('### Files');
    lines.push('');
    lines.push(`- [Info.plist](./Info.plist)`);
    if (app.executable && app.mainBinaryPath) {
        lines.push(`- [Main binary (\`${app.executable}\`)](./${app.executable})`);
    }
    lines.push('');

    renderInfoPlistSection(app, lines);
    for (const section of extraSections) lines.push(section.trimEnd(), '');

    lines.push('---');
    lines.push('_Generated by Tweak Studio._');
    lines.push('');

    return lines.join('\n');
}

/** Render engineering-relevant Info.plist fields. */
function renderInfoPlistSection(app: AppInfo, lines: string[]): void {
    const na = '_n/a_';
    const d = app.info;

    lines.push('### Info.plist');
    lines.push('');
    lines.push(`- **Minimum iOS:** ${app.minOS ?? na}`);
    lines.push(`- **Built with:** ${app.xcode ?? na}`);
    lines.push(`- **SDK:** ${app.sdk ?? na}`);
    if (app.executable) lines.push(`- **Executable:** \`${app.executable}\``);
    if (d.deviceFamily) lines.push(`- **Device family:** ${d.deviceFamily}`);
    if (d.requiredCapabilities.length) lines.push(`- **Required capabilities:** ${d.requiredCapabilities.join(', ')}`);
    if (d.urlSchemes.length) lines.push(`- **URL schemes:** ${d.urlSchemes.map(s => `\`${s}\``).join(', ')}`);
    if (d.backgroundModes.length) lines.push(`- **Background modes:** ${d.backgroundModes.join(', ')}`);
    if (d.atsArbitraryLoads !== undefined) {
        lines.push(`- **ATS allows arbitrary loads:** ${d.atsArbitraryLoads ? '⚠️ Yes' : 'No'}`);
    }
    if (d.usesNonExemptEncryption !== undefined) {
        lines.push(`- **Uses non-exempt encryption:** ${d.usesNonExemptEncryption ? 'Yes' : 'No'}`);
    }
    if (d.localizations.length) {
        lines.push(`- **Localizations (${d.localizations.length}):** ${d.localizations.join(', ')}`);
    }
    lines.push('');

    if (d.permissions.length) {
        lines.push(`**Permissions requested (${d.permissions.length})**`);
        lines.push('');
        for (const p of d.permissions) {
            const desc = p.description ? ` — ${p.description}` : '';
            lines.push(`- **${p.label}**${desc}`);
        }
        lines.push('');
    }
}

/**
 * Render the info document for an app and write it into the bundle as
 * `AppInfo.md`. Returns the absolute path to the written file.
 */
export function writeAppInfoDoc(app: AppInfo, extraSections: string[] = []): string {
    const docPath = path.join(app.appPath, kAppInfoDocName);
    fs.writeFileSync(docPath, renderAppInfoMarkdown(app, extraSections), 'utf8');
    return docPath;
}
