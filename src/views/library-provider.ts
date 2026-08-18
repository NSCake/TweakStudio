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
    | 'infoPlist'
    | 'kv'
    | 'group';

/** A single node in the IPA Library tree. */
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

    /** For 'app' nodes: the .app bundle path, if unpacked. */
    appPath?: string;
    /** For 'app' nodes: the .ipa path, if present. */
    ipaPath?: string;
    /** Pre-built children for info/config nodes (returned directly by getChildren). */
    childNodes?: LibraryNode[];
}

/**
 * Backs the IPA Library activity view. Presents the on-disk
 * `<storageLocation>/<year>/<Mon Day>/` structure as
 * Year → Month → Day → app, and expands unpacked apps into their
 * useful contents.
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
                location ? 'Library location does not exist' : 'Set your IPA library location…',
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

        // Group .ipa/.app pairs by base name.
        const bases = new Map<string, { ipa?: string; app?: string }>();
        const bucket = (base: string) => {
            let b = bases.get(base);
            if (!b) { b = {}; bases.set(base, b); }
            return b;
        };
        for (const entry of entries) {
            if (entry.isFile() && entry.name.toLowerCase().endsWith('.ipa')) {
                bucket(entry.name.slice(0, -4)).ipa = path.join(dayPath, entry.name);
            } else if (entry.isDirectory() && entry.name.toLowerCase().endsWith('.app')) {
                bucket(entry.name.slice(0, -4)).app = path.join(dayPath, entry.name);
            }
        }

        return [...bases.entries()]
            .sort((a, b) => a[0].localeCompare(b[0]))
            .map(([base, paths]) => {
                const unpacked = !!paths.app;
                const node = new LibraryNode(
                    'app',
                    base,
                    unpacked ? TreeItemCollapsibleState.Collapsed : TreeItemCollapsibleState.None,
                    paths.app ?? paths.ipa,
                );
                node.appPath = paths.app;
                node.ipaPath = paths.ipa;
                node.contextValue = unpacked ? 'unpackedApp' : 'packedIpa';
                node.iconPath = new ThemeIcon(unpacked ? 'device-mobile' : 'archive');
                node.description = unpacked ? undefined : 'Packed';
                node.tooltip = paths.app ?? paths.ipa;
                return node;
            });
    }

    // App → contents //

    private async appContents(appNode: LibraryNode): Promise<LibraryNode[]> {
        const appPath = appNode.appPath;
        if (!appPath) return [];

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
    private plistContainerNode(kind: NodeKind, label: string, filePath: string | undefined, icon: string): LibraryNode {
        const node = new LibraryNode(kind, label, TreeItemCollapsibleState.Collapsed, filePath);
        node.iconPath = new ThemeIcon(icon);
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

    private subdirs(dir: string): string[] {
        try {
            return fs.readdirSync(dir, { withFileTypes: true })
                .filter(e => e.isDirectory())
                .map(e => e.name);
        } catch {
            return [];
        }
    }
}
