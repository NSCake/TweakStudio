//
//  library-provider.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-07-24
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//

import * as vscode from 'vscode';
import { TreeItem, TreeItemCollapsibleState, ThemeIcon, Uri, EventEmitter, Event } from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import * as os from 'os';
import { gatherAppTreeInfo, listFrameworks, findPrivacyManifests, AppTreeInfo } from '../commands/lib/app-info';
import {
    gatherApkTreeInfo, kUnpackedApkSuffix, ApkTreeInfo, ApkComponent,
} from '../commands/lib/apk-info';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

type NodeKind =
    | 'message'
    | 'year'
    | 'month'
    | 'day'
    | 'app'
    | 'file'
    | 'frameworks'
    | 'framework'
    | 'nativeLibs'
    | 'infoPlist'
    | 'manifest'
    | 'kv'
    | 'group';

/** Which mobile platform an entry in the library belongs to. */
export type Platform = 'ios' | 'android';

/** The archive extension and unpacked-directory suffix for each platform. */
const PLATFORMS: { platform: Platform; archiveExt: string; unpackedExt: string; label: string }[] = [
    { platform: 'ios', archiveExt: '.ipa', unpackedExt: '.app', label: 'IPA' },
    { platform: 'android', archiveExt: '.apk', unpackedExt: kUnpackedApkSuffix, label: 'APK' },
];

/** A single node in the App Library tree. */
export class LibraryNode extends TreeItem {
    constructor(
        public readonly kind: NodeKind,
        label: string,
        collapsible: TreeItemCollapsibleState,
        /** Primary filesystem path this node represents (dir or file). */
        public readonly fsPath?: string,
    ) {
        super(label, collapsible);
    }

    /** For 'app' nodes: which platform this entry is. */
    platform?: Platform;
    /** For 'app' nodes: the unpacked .app bundle or .unpacked directory, if present. */
    appPath?: string;
    /** For 'app' nodes: the .ipa/.apk archive, if present. */
    archivePath?: string;
    /** Pre-built children for info/config nodes (returned directly by getChildren). */
    childNodes?: LibraryNode[];
}

/**
 * Backs the App Library activity view. Presents the on-disk
 * `<storageLocation>/<year>/<Mon Day>/` structure as
 * Year → Month → Day → app, and expands unpacked apps into their
 * useful contents. IPAs and APKs live side by side, tagged by format.
 */
export class LibraryProvider implements vscode.TreeDataProvider<LibraryNode> {
    /** Shared instance, set at activation, so commands can trigger refreshes. */
    static shared: LibraryProvider | undefined;

    private _onDidChangeTreeData = new EventEmitter<LibraryNode | undefined | void>();
    readonly onDidChangeTreeData: Event<LibraryNode | undefined | void> = this._onDidChangeTreeData.event;

    /**
     * Whether the library lives outside the workspace. This is a single fact
     * about the one library root, so it's computed once and only recomputed
     * when the workspace folders or the configured location change.
     */
    private _libraryIsExternal: boolean | undefined;

    constructor() {
        // Both of these can change whether the library is inside the workspace,
        // which flips the reveal affordance on file rows.
        vscode.workspace.onDidChangeWorkspaceFolders(() => this.invalidateAndRefresh());
        vscode.workspace.onDidChangeConfiguration(e => {
            if (e.affectsConfiguration('tweakstudio.ipa.storageLocation')) this.invalidateAndRefresh();
        });
    }

    refresh(): void {
        this._onDidChangeTreeData.fire();
    }

    private invalidateAndRefresh(): void {
        this._libraryIsExternal = undefined;
        this.refresh();
    }

    /** True when the library root is not inside any open workspace folder. Memoized. */
    private libraryIsExternal(): boolean {
        if (this._libraryIsExternal === undefined) {
            const location = this.libraryLocation();
            this._libraryIsExternal = !location || !vscode.workspace.getWorkspaceFolder(Uri.file(location));
        }
        return this._libraryIsExternal;
    }

    getTreeItem(element: LibraryNode): TreeItem {
        return element;
    }

    async getChildren(element?: LibraryNode): Promise<LibraryNode[]> {
        try {
            if (!element) return this.rootChildren();
            // Info/config nodes carry their (small) subtree pre-built.
            if (element.childNodes) return element.childNodes;
            switch (element.kind) {
                case 'year': return this.monthChildren(element.fsPath!);
                case 'month': return this.dayChildren(element.fsPath!, element.label as string);
                case 'day': return this.appChildren(element.fsPath!);
                case 'app': return await this.appContents(element);
                case 'frameworks': return this.frameworkChildren(element.fsPath!);
                default: return [];
            }
        } catch (error: any) {
            return [new LibraryNode('message', `Error: ${error.message}`, TreeItemCollapsibleState.None)];
        }
    }

    // Library root //

    /** Resolve and validate the configured library location. */
    private libraryLocation(): string | undefined {
        let location = vscode.workspace.getConfiguration('tweakstudio.ipa').get<string>('storageLocation');
        if (!location) return undefined;
        if (location.startsWith('~')) location = path.join(os.homedir(), location.slice(1));
        return location;
    }

    private rootChildren(): LibraryNode[] {
        const location = this.libraryLocation();
        if (!location || !fs.existsSync(location)) {
            const message = new LibraryNode(
                'message',
                location ? 'Library location does not exist' : 'Set your app library location…',
                TreeItemCollapsibleState.None,
            );
            message.command = {
                command: 'workbench.action.openSettings',
                title: 'Open Settings',
                arguments: ['tweakstudio.ipa.storageLocation'],
            };
            message.iconPath = new ThemeIcon('gear');
            return [message];
        }

        // Year folders (e.g. "2026"), newest first.
        const years = this.subdirs(location)
            .filter(name => /^\d{4}$/.test(name))
            .sort((a, b) => Number(b) - Number(a));

        if (years.length === 0) {
            return [new LibraryNode('message', 'Library is empty', TreeItemCollapsibleState.None)];
        }

        return years.map(year => {
            const node = new LibraryNode('year', year, TreeItemCollapsibleState.Expanded, path.join(location, year));
            node.iconPath = new ThemeIcon('calendar');
            return node;
        });
    }

    // Year → Month //

    private monthChildren(yearPath: string): LibraryNode[] {
        // Day folders are "Mon Day" (e.g. "Jul 24"); synthesize a month level.
        const present = new Set<string>();
        for (const name of this.subdirs(yearPath)) {
            const month = name.split(' ')[0];
            if (MONTHS.includes(month)) present.add(month);
        }

        return [...present]
            .sort((a, b) => MONTHS.indexOf(b) - MONTHS.indexOf(a))
            .map(month => {
                const node = new LibraryNode('month', month, TreeItemCollapsibleState.Collapsed, yearPath);
                node.iconPath = new ThemeIcon('folder');
                return node;
            });
    }

    // Month → Day //

    private dayChildren(yearPath: string, month: string): LibraryNode[] {
        const dayFolders = this.subdirs(yearPath)
            .filter(name => name.split(' ')[0] === month)
            .sort((a, b) => (Number(b.split(' ')[1]) || 0) - (Number(a.split(' ')[1]) || 0));

        return dayFolders.map(folder => {
            const node = new LibraryNode('day', folder, TreeItemCollapsibleState.Collapsed, path.join(yearPath, folder));
            node.iconPath = new ThemeIcon('folder');
            return node;
        });
    }

    // Day → Apps //

    private appChildren(dayPath: string): LibraryNode[] {
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(dayPath, { withFileTypes: true });
        } catch {
            return [];
        }

        // Group each archive with its unpacked form, keyed by platform and
        // base name so an IPA and an APK of the same app stay separate rows.
        interface Entry { platform: Platform; label: string; base: string; archive?: string; unpacked?: string }
        const bases = new Map<string, Entry>();

        const bucket = (platform: Platform, label: string, base: string) => {
            const key = `${platform}:${base}`;
            let b = bases.get(key);
            if (!b) { b = { platform, label, base }; bases.set(key, b); }
            return b;
        };

        for (const entry of entries) {
            const name = entry.name.toLowerCase();
            for (const { platform, archiveExt, unpackedExt, label } of PLATFORMS) {
                if (entry.isFile() && name.endsWith(archiveExt)) {
                    const base = entry.name.slice(0, -archiveExt.length);
                    bucket(platform, label, base).archive = path.join(dayPath, entry.name);
                } else if (entry.isDirectory() && name.endsWith(unpackedExt)) {
                    const base = entry.name.slice(0, -unpackedExt.length);
                    bucket(platform, label, base).unpacked = path.join(dayPath, entry.name);
                }
            }
        }

        return [...bases.values()]
            .sort((a, b) => a.base.localeCompare(b.base) || a.label.localeCompare(b.label))
            .map(entry => {
                const unpacked = !!entry.unpacked;
                const node = new LibraryNode(
                    'app',
                    entry.base,
                    unpacked ? TreeItemCollapsibleState.Collapsed : TreeItemCollapsibleState.None,
                    entry.unpacked ?? entry.archive,
                );
                node.platform = entry.platform;
                node.appPath = entry.unpacked;
                node.archivePath = entry.archive;
                node.contextValue = unpacked ? 'unpackedApp' : 'packedArchive';
                node.iconPath = new ThemeIcon(unpacked ? 'device-mobile' : 'archive');
                // Always tag the format; note when it hasn't been unpacked yet.
                node.description = unpacked ? entry.label : `${entry.label} · Packed`;
                node.tooltip = entry.unpacked ?? entry.archive;
                return node;
            });
    }

    // App → contents //

    private async appContents(appNode: LibraryNode): Promise<LibraryNode[]> {
        const appPath = appNode.appPath;
        if (!appPath) return [];

        return appNode.platform === 'android'
            ? this.apkContents(appPath)
            : this.iosAppContents(appPath);
    }

    private async iosAppContents(appPath: string): Promise<LibraryNode[]> {
        const ti = await gatherAppTreeInfo(appPath);
        const children: LibraryNode[] = [];

        // Main binary (leaf: click reveals it)
        if (ti.mainBinaryPath) {
            children.push(this.fileNode(`Main binary (${path.basename(ti.mainBinaryPath)})`, ti.mainBinaryPath, 'file-binary'));
        }

        // Info.plist (expandable: its facts nest underneath)
        const infoPlist = path.join(appPath, 'Info.plist');
        if (fs.existsSync(infoPlist)) {
            const node = this.plistContainerNode('infoPlist', 'Info.plist', infoPlist, 'file-code');
            node.childNodes = this.buildInfoPlistChildren(ti);
            children.push(node);
        }

        // Frameworks
        if (listFrameworks(appPath).length > 0) {
            const frameworks = new LibraryNode('frameworks', 'Frameworks', TreeItemCollapsibleState.Collapsed, path.join(appPath, 'Frameworks'));
            frameworks.iconPath = new ThemeIcon('library');
            children.push(frameworks);
        }

        // Privacy manifests (.xcprivacy) — its own section; each row reveals the file.
        const manifests = findPrivacyManifests(appPath);
        if (manifests.length) {
            const section = new LibraryNode('group', 'Privacy Manifests', TreeItemCollapsibleState.Collapsed);
            section.iconPath = new ThemeIcon('shield');
            section.description = String(manifests.length);
            section.childNodes = manifests.map(m => {
                const node = this.fileNode(m.owner, m.path, 'lock');
                node.description = path.basename(m.path);
                return node;
            });
            children.push(section);
        }

        return children;
    }

    // Unpacked APK → contents //

    /** The Android mirror of `iosAppContents`. */
    private async apkContents(unpackedPath: string, archivePath?: string): Promise<LibraryNode[]> {
        const [ti, contributed] = await Promise.all([
            gatherApkTreeInfo(unpackedPath),
            inspectorTreeRows({ platform: 'android', path: unpackedPath, archivePath }),
        ]);
        const children: LibraryNode[] = [];

        // The manifest, expandable into the facts it carries.
        if (ti.manifestPath) {
            const node = this.plistContainerNode('manifest', 'AndroidManifest.xml', ti.manifestPath, 'file-code');
            node.childNodes = this.buildManifestChildren(ti);
            children.push(node);
        }

        // The readable manifest we wrote at unpack time (leaf: click opens it).
        if (ti.decodedManifestPath) {
            children.push(this.fileNode('Decoded manifest', ti.decodedManifestPath, 'file-code'));
        }

        children.push(...contributed.map(row => this.contributedNode(row)));

        // DEX bytecode
        if (ti.dexFiles.length) {
            const section = this.groupNode('DEX', 'file-binary');
            section.description = String(ti.dexFiles.length);
            section.childNodes = ti.dexFiles.map(dex =>
                this.fileNode(path.basename(dex), dex, 'file-binary'));
            children.push(section);
        }

        // Native libraries, grouped by ABI
        if (ti.nativeLibs.length) {
            const total = ti.nativeLibs.reduce((sum, g) => sum + g.libs.length, 0);
            const section = new LibraryNode(
                'nativeLibs', 'Native Libraries', TreeItemCollapsibleState.Collapsed,
                path.join(unpackedPath, 'lib'),
            );
            section.iconPath = new ThemeIcon('library');
            section.description = `${total} in ${ti.nativeLibs.length} ABI${ti.nativeLibs.length === 1 ? '' : 's'}`;
            section.childNodes = ti.nativeLibs.map(group => {
                const abiNode = this.groupNode(group.abi, 'chip');
                abiNode.description = String(group.libs.length);
                abiNode.childNodes = group.libs.map(lib => {
                    const libPath = path.join(unpackedPath, 'lib', group.abi, lib);
                    const node = this.fileNode(lib, libPath, 'package');
                    if (/flutter/i.test(lib)) node.description = 'Flutter';
                    else if (/hermes|reactnative/i.test(lib)) node.description = 'React Native';
                    return node;
                });
                return abiNode;
            });
            children.push(section);
        }

        return children;
    }

    // AndroidManifest.xml subtree //

    private buildManifestChildren(ti: ApkTreeInfo): LibraryNode[] {
        const m = ti.manifest;

        // Kept directly under the manifest: the fields worth seeing at a glance.
        const rows: LibraryNode[] = [];
        const kv = (label: string, value?: string) => { if (value) rows.push(this.kvNode(label, value)); };
        kv('Package', ti.packageName);
        kv('Version', ti.version);
        kv('Minimum SDK', m.minSdk);
        kv('Target SDK', m.targetSdk);

        // Security-relevant flags, called out rather than buried under "More…".
        if (m.debuggable) rows.push(this.kvNode('Debuggable', '⚠️ Yes'));
        if (m.usesCleartextTraffic !== undefined) {
            rows.push(this.kvNode('Cleartext traffic', m.usesCleartextTraffic ? '⚠️ Allowed' : 'Blocked'));
        }

        if (m.exportedComponents.length) {
            const group = this.groupNode('Exported Components', 'broadcast');
            group.description = String(m.exportedComponents.length);
            group.childNodes = m.exportedComponents.map(c => this.buildComponentNode(c));
            rows.push(group);
        }

        if (m.deepLinks.length) {
            const group = this.groupNode('Deep Links', 'link');
            group.description = String(m.deepLinks.length);
            group.childNodes = m.deepLinks.map(link => {
                const target = `${link.scheme}://${link.host ?? ''}${link.path ?? ''}`;
                const node = this.kvNode(target, link.component);
                node.tooltip = `${target} → ${link.component}`;
                return node;
            });
            rows.push(group);
        }

        if (m.permissions.length) {
            const group = this.groupNode(`Permissions (${m.permissions.length})`, 'key');
            group.childNodes = m.permissions.map(p => {
                const node = this.kvNode(p.label, p.description);
                node.tooltip = p.description;
                return node;
            });
            rows.push(group);
        }

        // Everything else — nice to have, tucked under "More…".
        const more: LibraryNode[] = [];
        const moreKv = (label: string, value?: string) => { if (value) more.push(this.kvNode(label, value)); };
        moreKv('Compiled against SDK', m.compileSdk);
        moreKv('Launcher activity', m.launcherActivity);
        moreKv('Shared user ID', m.sharedUserId);
        moreKv('Network security config', m.networkSecurityConfig);
        if (m.allowBackup !== undefined) moreKv('Allows backup', m.allowBackup ? 'Yes' : 'No');
        moreKv('Components',
            `${m.componentCounts.activities} activities, ${m.componentCounts.services} services, ` +
            `${m.componentCounts.receivers} receivers, ${m.componentCounts.providers} providers`);
        if (m.urlSchemes.length) moreKv('URL schemes', m.urlSchemes.join(', '));
        if (m.localizations.length) moreKv('Localizations', String(m.localizations.length));
        if (m.customPermissions.length) {
            const group = this.groupNode(`Non-platform permissions (${m.customPermissions.length})`, 'key');
            group.childNodes = m.customPermissions.map(p => this.plainNode(p));
            more.push(group);
        }
        if (m.features.length) {
            const group = this.groupNode(`Device features (${m.features.length})`, 'circuit-board');
            group.childNodes = m.features.map(f => {
                const node = this.kvNode(f.name, f.required ? 'Required' : 'Optional');
                node.tooltip = f.name;
                return node;
            });
            more.push(group);
        }

        if (more.length) {
            const moreNode = this.groupNode('More…', 'ellipsis');
            moreNode.childNodes = more;
            rows.push(moreNode);
        }

        return rows;
    }

    private buildComponentNode(component: ApkComponent): LibraryNode {
        const node = new LibraryNode('kv', component.name, TreeItemCollapsibleState.None);
        // An implied export is the riskier case: nobody opted into it.
        const how = component.impliedExport ? 'implied' : component.kind;
        node.description = component.permission ? `${how} · guarded` : how;
        node.tooltip = component.permission
            ? `${component.kind} — guarded by ${component.permission}`
            : `${component.kind}${component.impliedExport ? ' — exported implicitly by an intent-filter' : ''}`;
        node.iconPath = new ThemeIcon(component.permission ? 'shield' : 'radio-tower');
        return node;
    }

    // Info.plist subtree //

    private buildInfoPlistChildren(ti: AppTreeInfo): LibraryNode[] {
        const d = ti.info;

        // Kept directly under Info.plist: the fields worth seeing at a glance.
        const rows: LibraryNode[] = [];
        const kv = (label: string, value?: string) => { if (value) rows.push(this.kvNode(label, value)); };
        kv('Bundle ID', ti.bundleId);
        kv('Version', ti.version);
        kv('Minimum iOS', ti.minOS);
        kv('Built with', ti.xcode);
        if (d.ats && typeof d.ats === 'object') {
            const ats = this.plistValueNode('App Transport Security', d.ats);
            ats.iconPath = new ThemeIcon('globe');
            rows.push(ats);
        }

        // Everything else — nice to have, tucked under "More…".
        const more: LibraryNode[] = [];
        const moreKv = (label: string, value?: string) => { if (value) more.push(this.kvNode(label, value)); };
        moreKv('SDK', ti.sdk);
        moreKv('Executable', ti.executable);
        moreKv('Device family', d.deviceFamily);
        if (d.requiredCapabilities.length) moreKv('Required capabilities', d.requiredCapabilities.join(', '));
        if (d.urlSchemes.length) moreKv('URL schemes', d.urlSchemes.join(', '));
        if (d.backgroundModes.length) moreKv('Background modes', d.backgroundModes.join(', '));
        if (d.usesNonExemptEncryption !== undefined) moreKv('Non-exempt encryption', d.usesNonExemptEncryption ? 'Yes' : 'No');
        if (d.localizations.length) moreKv('Localizations', String(d.localizations.length));
        if (d.permissions.length) {
            const group = this.groupNode(`Permissions (${d.permissions.length})`, 'key');
            group.childNodes = d.permissions.map(p => {
                const n = this.kvNode(p.label, p.description || '');
                n.tooltip = p.description;
                return n;
            });
            more.push(group);
        }

        if (more.length) {
            const moreNode = this.groupNode('More…', 'ellipsis');
            moreNode.childNodes = more;
            rows.push(moreNode);
        }

        return rows;
    }

    /**
     * Render an arbitrary plist value (scalar / array / dict) as a tree node,
     * recursing into containers. Used to surface the full ATS dictionary.
     */
    private plistValueNode(label: string, value: any): LibraryNode {
        if (Array.isArray(value)) {
            if (value.length === 0) return this.kvNode(label, '(empty)');
            const node = this.groupNode(`${label} (${value.length})`, 'symbol-array');
            node.childNodes = value.map((v, i) => this.plistValueNode(String(i), v));
            return node;
        }
        if (value && typeof value === 'object') {
            const keys = Object.keys(value);
            if (keys.length === 0) return this.kvNode(label, '(empty)');
            const node = this.groupNode(label, 'json');
            node.childNodes = keys.map(k => this.plistValueNode(k, value[k]));
            return node;
        }
        const display = typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value);
        return this.kvNode(label, display);
    }

    /** Convert a row from another extension's app inspector into a node. */
    private contributedNode(row: AppTreeRow): LibraryNode {
        const children = row.children?.map(child => this.contributedNode(child)) ?? [];
        let node: LibraryNode;
        if (children.length) {
            node = this.plistContainerNode('group', row.label, row.filePath);
            node.childNodes = children;
        } else if (row.filePath) {
            node = this.fileNode(row.label, row.filePath, 'file');
        } else {
            node = row.description ? this.kvNode(row.label, row.description) : this.plainNode(row.label);
        }
        if (row.icon) node.iconPath = new ThemeIcon(row.icon);
        if (row.description) node.description = row.description;
        if (row.tooltip) node.tooltip = row.tooltip;
        return node;
    }

    private frameworkChildren(frameworksDir: string): LibraryNode[] {
        return listFrameworks(path.dirname(frameworksDir)).map(fwPath => {
            const name = path.basename(fwPath);
            const node = new LibraryNode('framework', name, TreeItemCollapsibleState.None, fwPath);
            node.iconPath = new ThemeIcon('package');
            node.resourceUri = Uri.file(fwPath);
            node.command = this.revealCommand(fwPath);
            node.contextValue = this.libraryIsExternal() ? 'libraryFrameworkExternal' : 'libraryFramework';
            if (/flutter/i.test(name)) node.description = 'Flutter';
            return node;
        });
    }

    // Helpers //

    private fileNode(label: string, filePath: string, icon: string): LibraryNode {
        const node = new LibraryNode('file', label, TreeItemCollapsibleState.None, filePath);
        node.resourceUri = Uri.file(filePath);
        node.iconPath = new ThemeIcon(icon);
        node.tooltip = filePath;
        node.command = this.revealCommand(filePath);
        // When the library lives outside the workspace, Explorer reveal can't
        // find it, so expose a Reveal-in-Finder inline button on the row.
        node.contextValue = this.libraryIsExternal() ? 'libraryFileExternal' : 'libraryFile';
        return node;
    }

    /**
     * An expandable node representing a .plist file. Clicking expands to show
     * the parsed info; the raw file is reachable via the Reveal-in-Finder
     * inline button when the library is outside the workspace.
     */
    private plistContainerNode(kind: NodeKind, label: string, filePath: string | undefined, icon?: string): LibraryNode {
        const node = new LibraryNode(kind, label, TreeItemCollapsibleState.Collapsed, filePath);
        if (icon) node.iconPath = new ThemeIcon(icon);
        if (filePath) {
            node.resourceUri = Uri.file(filePath);
            node.tooltip = filePath;
            node.contextValue = this.libraryIsExternal() ? 'libraryFileExternal' : 'libraryFile';
        }
        return node;
    }

    /** A `Label: value` leaf row. */
    private kvNode(label: string, value: string): LibraryNode {
        const node = new LibraryNode('kv', label, TreeItemCollapsibleState.None);
        node.description = value;
        node.tooltip = `${label}: ${value}`;
        return node;
    }

    /** A plain single-string leaf row (framework/function/class names, notes). */
    private plainNode(label: string): LibraryNode {
        const node = new LibraryNode('kv', label, TreeItemCollapsibleState.None);
        node.tooltip = label;
        return node;
    }

    /** An expandable grouping row whose children are set by the caller. */
    private groupNode(label: string, icon: string): LibraryNode {
        const node = new LibraryNode('group', label, TreeItemCollapsibleState.Collapsed);
        node.iconPath = new ThemeIcon(icon);
        return node;
    }

    /** Reveal a file/folder in the Explorer pane when its node is clicked. */
    private revealCommand(fsPath: string): vscode.Command {
        return {
            command: 'revealInExplorer',
            title: 'Reveal in Explorer',
            arguments: [Uri.file(fsPath)],
        };
    }

}
