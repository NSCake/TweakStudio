//
//  extension-api.ts
//  Tweak Studio
//
//  Created by Tanner Bennett on 2026-12-09
//  Copyright © 2026 Tanner Bennett. All rights reserved.
//
//  The API `activate()` returns, so other extensions can add to what the App
//  Library shows about an app and react to apps being unpacked.
//

import * as vscode from 'vscode';

/** An unpacked app in the App Library. */
export interface InspectedApp {
    platform: 'ios' | 'android';
    /** The unpacked .app bundle or .unpacked directory. */
    path: string;
    /** The .ipa/.apk it came from, when known. */
    archivePath?: string;
    /** iOS: the main executable, when Info.plist names one that exists. */
    mainBinaryPath?: string;
}

/** A row nested under an unpacked app in the App Library view. */
export interface AppTreeRow {
    label: string;
    description?: string;
    tooltip?: string;
    /** A codicon id, e.g. 'shield'. */
    icon?: string;
    /** The file this row stands for; gives it the library's reveal affordances. */
    filePath?: string;
    children?: AppTreeRow[];
}

/** Contributes to the App Library view and to the app info document. */
export interface AppInspector {
    /** Rows shown under the app, after its Info.plist or manifest. */
    treeRows?(app: InspectedApp): Promise<AppTreeRow[]>;
    /** A Markdown section, starting with a `###` heading, appended to the info document. */
    infoSection?(app: InspectedApp): Promise<string | undefined>;
}

export interface TweakStudioApi {
    registerAppInspector(inspector: AppInspector): vscode.Disposable;
    /** Fires after an IPA or APK is unpacked. */
    readonly onDidUnpackApp: vscode.Event<InspectedApp>;
}

const inspectors = new Set<AppInspector>();
const inspectorsChanged = new vscode.EventEmitter<void>();
const appUnpacked = new vscode.EventEmitter<InspectedApp>();

/** Fires when an inspector is added or removed, so views can redraw. */
export const onDidChangeAppInspectors = inspectorsChanged.event;

export const tweakStudioApi: TweakStudioApi = {
    registerAppInspector(inspector) {
        inspectors.add(inspector);
        inspectorsChanged.fire();
        return new vscode.Disposable(() => {
            if (inspectors.delete(inspector)) inspectorsChanged.fire();
        });
    },
    onDidUnpackApp: appUnpacked.event,
};

export function notifyAppUnpacked(app: InspectedApp): void {
    appUnpacked.fire(app);
}

/** Runs `call` on every inspector, dropping inspectors that throw so one can't break the rest. */
async function collect<T>(call: (inspector: AppInspector) => Promise<T | undefined> | undefined): Promise<T[]> {
    const results = await Promise.all([...inspectors].map(async inspector => {
        try {
            return await call(inspector);
        } catch (error) {
            console.error('Tweak Studio: an app inspector failed', error);
            return undefined;
        }
    }));
    return results.filter(r => r !== undefined) as T[];
}

export async function inspectorTreeRows(app: InspectedApp): Promise<AppTreeRow[]> {
    return (await collect(i => i.treeRows?.(app))).flat();
}

export async function inspectorInfoSections(app: InspectedApp): Promise<string[]> {
    return collect(i => i.infoSection?.(app));
}
